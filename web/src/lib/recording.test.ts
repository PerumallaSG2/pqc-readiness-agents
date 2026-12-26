import { expect, it } from 'vitest';
import run from '../data/run.json';
import { readableFrom, yearsExposed } from './recording';

it('opens each recording when it should', () => {
  expect(readableFrom('none', 2040)).toBe(2026);
  expect(readableFrom('classical', 2040)).toBe(2040);
  expect(readableFrom('classical', 2020)).toBe(2026);
  expect(readableFrom('hybrid', 2027)).toBeNull();
});

it('counts the years in which a secret is out too early', () => {
  expect(yearsExposed('none', 2040, 10)).toBe(10);
  expect(yearsExposed('classical', 2030, 10)).toBe(6);
  expect(yearsExposed('classical', 2040, 10)).toBe(0);
  expect(yearsExposed('hybrid', 2027, 25)).toBe(0);
});

it('has a complete run: one critical problem and one fix for every endpoint', () => {
  expect(run.endpoints).toHaveLength(run.problems.before.critical);
  expect(run.problems.after.critical).toBe(0);
  for (const e of run.endpoints) {
    expect(e.severity).toBe('critical');
    expect(e.fix.diffs.length).toBeGreaterThan(0);
    expect(e.fix.after.group).toBe(e.fix.after.state === 'protected' ? 'X25519MLKEM768' : null);
  }
  expect(run.alerts.loosened.length).toBeGreaterThan(0);
  expect(run.alerts.stopped.length).toBeGreaterThan(0);
});
