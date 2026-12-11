import { randomBytes, randomUUID } from 'node:crypto';
import { DEPARTMENTS, ROOMS_BY_ID } from './building.mjs';

export class Simulation {
  constructor(random = Math.random) {
    this.random = random;
    this.rooms = [...ROOMS_BY_ID.values()];
    this.people = Array.from({ length: 180 }, (_, index) => ({
      badgeId: `sim-${randomBytes(8).toString('hex')}`,
      department: DEPARTMENTS[Math.floor(index / 45)].id,
      roomId: this.rooms[index % this.rooms.length].id
    }));
    this.temperatures = new Map(this.rooms.map(room => [room.id, 21 + random() * 2]));
  }
  next() {
    const counts = new Map(this.rooms.map(room => [room.id, this.people.filter(person => person.roomId === room.id).length]));
    const scans = new Map(this.rooms.map(room => [room.id, 0]));
    for (const person of this.people) {
      if (this.random() > 0.1) continue;
      const current = ROOMS_BY_ID.get(person.roomId);
      const candidates = this.rooms.filter(room => counts.get(room.id) < room.capacity &&
        (room.floor === current.floor || this.random() < 0.15));
      const target = candidates[Math.floor(this.random() * candidates.length)];
      if (target && target.id !== person.roomId) {
        counts.set(person.roomId, counts.get(person.roomId) - 1);
        counts.set(target.id, counts.get(target.id) + 1);
        scans.set(target.id, scans.get(target.id) + 1);
        person.roomId = target.id;
      }
    }
    return {
      batchId: randomUUID(), at: new Date().toISOString(),
      occupants: this.people.map(person => ({ ...person })),
      sensors: this.rooms.map(room => {
        const target = 20.5 + counts.get(room.id) * 0.065 + (room.floor - 1) * 0.25;
        const temperature = Math.max(19, Math.min(27, this.temperatures.get(room.id) * 0.92 +
          target * 0.08 + (this.random() - 0.5) * 0.12));
        this.temperatures.set(room.id, temperature);
        return { roomId: room.id, temperature: Math.round(temperature * 10) / 10,
          motion: counts.get(room.id) ? Math.max(1, Math.round(counts.get(room.id) * this.random())) : 0,
          badgeScans: scans.get(room.id) };
      })
    };
  }
}
