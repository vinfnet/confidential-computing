export const DEPARTMENTS = Object.freeze([
  { id: 'engineering', name: 'Engineering', color: '#47d7c5' },
  { id: 'finance', name: 'Finance', color: '#a898ff' },
  { id: 'operations', name: 'Operations', color: '#f5bc63' },
  { id: 'people', name: 'People & culture', color: '#ef8cb3' }
]);
const ROOMS = [
  ['studio', 'Open studio', 36], ['meeting', 'Meeting suite', 16], ['lab', 'Innovation lab', 24],
  ['cafe', 'Social kitchen', 24], ['focus', 'Focus space', 16], ['collaboration', 'Collaboration hub', 24]
];
export const FLOOR_NAMES = ['Welcome & connect', 'Create & collaborate', 'Explore & innovate', 'Plan & inspire'];
export const ROOMS_BY_ID = new Map(Array.from({ length: 4 }, (_, floor) =>
  ROOMS.map(([type, name, capacity], index) => ({
    id: `f${floor + 1}-${type}`, floor: floor + 1, name, type, capacity,
    x: 35 + (index % 3) * 315, y: index < 3 ? 30 : 330, width: 300, height: 190
  }))).flat().map(room => [room.id, Object.freeze(room)]));
export const PRIVACY = Object.freeze({
  minimumDepartmentGroup: 5, rawRetentionSeconds: 0, storedData: 'aggregate snapshots only',
  identityFieldsReleased: 0,
  notice: 'Synthetic data only. Department groups below five are suppressed. Dots illustrate room-level counts, not identifiable people or tracked journeys. Aggregation is not a formal anonymity guarantee.'
});

export function validateBatch(batch, now = Date.now()) {
  const exactKeys = (object, keys) => object && typeof object === 'object' && !Array.isArray(object) &&
    Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));
  if (!exactKeys(batch, ['batchId', 'at', 'occupants', 'sensors']) ||
      typeof batch.batchId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(batch.batchId) ||
      typeof batch.at !== 'string' || !Number.isFinite(Date.parse(batch.at)) ||
      Math.abs(now - Date.parse(batch.at)) > 60000 ||
      !Array.isArray(batch.occupants) || batch.occupants.length !== 180 ||
      !Array.isArray(batch.sensors) || batch.sensors.length !== ROOMS_BY_ID.size) {
    throw new Error('Invalid or stale synthetic batch');
  }
  const badges = new Set();
  const populations = new Map();
  for (const person of batch.occupants) {
    if (!exactKeys(person, ['badgeId', 'department', 'roomId']) ||
        typeof person.badgeId !== 'string' || !/^sim-[a-f0-9]{16}$/.test(person.badgeId) ||
        badges.has(person.badgeId) || !DEPARTMENTS.some(item => item.id === person.department) ||
        !ROOMS_BY_ID.has(person.roomId)) throw new Error('Invalid synthetic occupant');
    badges.add(person.badgeId);
    populations.set(person.roomId, (populations.get(person.roomId) || 0) + 1);
  }
  const rooms = new Set();
  for (const sensor of batch.sensors) {
    if (!exactKeys(sensor, ['roomId', 'temperature', 'motion', 'badgeScans']) ||
        !ROOMS_BY_ID.has(sensor.roomId) || rooms.has(sensor.roomId) ||
        !Number.isFinite(sensor.temperature) || sensor.temperature < 10 || sensor.temperature > 40 ||
        !Number.isInteger(sensor.motion) || sensor.motion < 0 || sensor.motion > 200 ||
        !Number.isInteger(sensor.badgeScans) || sensor.badgeScans < 0 || sensor.badgeScans > 180 ||
        (populations.get(sensor.roomId) || 0) > ROOMS_BY_ID.get(sensor.roomId).capacity) {
      throw new Error('Invalid sensor or room capacity');
    }
    rooms.add(sensor.roomId);
  }
  return batch;
}
const round = value => Math.round(value * 10) / 10;
const departmentCounts = people => DEPARTMENTS.map(department => {
  const count = people.filter(person => person.department === department.id).length;
  return { ...department, count: count > 0 && count < PRIVACY.minimumDepartmentGroup ? null : count };
});

export function aggregate(batch) {
  validateBatch(batch);
  const floors = FLOOR_NAMES.map((name, index) => {
    const rooms = [...ROOMS_BY_ID.values()].filter(room => room.floor === index + 1).map(room => {
      const people = batch.occupants.filter(person => person.roomId === room.id);
      const sensor = batch.sensors.find(item => item.roomId === room.id);
      return { ...room, occupancy: people.length, temperature: round(sensor.temperature),
        motion: sensor.motion, departments: departmentCounts(people) };
    });
    return { id: index + 1, name, occupancy: rooms.reduce((sum, room) => sum + room.occupancy, 0),
      capacity: rooms.reduce((sum, room) => sum + room.capacity, 0),
      averageTemperature: round(rooms.reduce((sum, room) => sum + room.temperature, 0) / rooms.length), rooms };
  });
  return {
    generatedAt: batch.at,
    building: { name: 'Contoso Meridian', floors: 4, capacity: floors.reduce((sum, floor) => sum + floor.capacity, 0),
      occupancy: batch.occupants.length,
      averageTemperature: round(floors.reduce((sum, floor) => sum + floor.averageTemperature, 0) / 4) },
    departments: departmentCounts(batch.occupants), floors, privacy: PRIVACY
  };
}
