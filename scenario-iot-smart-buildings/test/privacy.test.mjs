import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aggregate, validateBatch, ROOMS_BY_ID } from '../src/building.mjs';
import { Simulation } from '../src/simulation.mjs';

test('only aggregate room data crosses the privacy boundary, with small department groups suppressed', () => {
  const batch = new Simulation().next();
  const snapshot = aggregate(batch);
  const serialized = JSON.stringify(snapshot);
  for (const person of batch.occupants) assert.equal(serialized.includes(person.badgeId), false);
  assert.equal(serialized.includes('badgeId'), false);
  assert.equal(serialized.includes('roomId'), false);
  assert.equal(snapshot.floors.length, 4);
  assert.equal(snapshot.floors.flatMap(floor => floor.rooms).length, 24);
  assert.equal(snapshot.building.occupancy, 180);
  for (const floor of snapshot.floors) {
    assert.equal(floor.occupancy, floor.rooms.reduce((sum, room) => sum + room.occupancy, 0));
    for (const room of floor.rooms) {
      for (const department of room.departments) {
        const actual = batch.occupants.filter(person => person.roomId === room.id && person.department === department.id).length;
        assert.equal(department.count, actual > 0 && actual < 5 ? null : actual);
      }
    }
  }
});

test('ingestion rejects identity fields, unknown rooms, duplicates, stale data and excessive populations', () => {
  for (const mutate of [
    batch => { batch.batchId = '-'.repeat(36); },
    batch => { batch.occupants[0].name = 'not-allowed'; },
    batch => { batch.occupants[0].roomId = 'unknown'; },
    batch => { batch.occupants[1].badgeId = batch.occupants[0].badgeId; },
    batch => { batch.at = new Date(Date.now() - 61000).toISOString(); },
    batch => { batch.sensors[0].temperature = Infinity; },
    batch => { batch.sensors[1].roomId = batch.sensors[0].roomId; },
    batch => { batch.occupants.forEach(person => { person.roomId = 'f1-meeting'; }); }
  ]) {
    const batch = new Simulation().next();
    mutate(batch);
    assert.throws(() => validateBatch(batch), /Invalid/);
  }
});

test('simulated staff move while retaining population and respecting every room capacity', () => {
  const simulation = new Simulation();
  const first = simulation.people.map(person => person.roomId);
  let totalMoves = 0;
  for (let tick = 0; tick < 300; tick++) {
    const batch = simulation.next();
    assert.doesNotThrow(() => validateBatch(batch));
    assert.equal(new Set(batch.occupants.map(person => person.badgeId)).size, 180);
    totalMoves += batch.sensors.reduce((sum, sensor) => sum + sensor.badgeScans, 0);
    for (const room of ROOMS_BY_ID.values()) {
      assert.ok(batch.occupants.filter(person => person.roomId === room.id).length <= room.capacity);
    }
  }
  assert.ok(totalMoves > 100);
  assert.ok(simulation.people.some((person, index) => person.roomId !== first[index]));
});
