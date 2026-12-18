/**
 * MV3 service worker entry point. It only wires the real chrome APIs and the core
 * engine into the testable background factory; listeners are registered synchronously
 * during the first evaluation so Chrome can deliver events to a freshly started worker.
 */
import { ENGINE_VERSION, createEngine } from '../core/engine.js';
import { sanitizeReputation } from '../core/reputation.js';
import { createBackground, wireListeners } from './background.js';

const background = createBackground({
  chrome,
  engineFactory: createEngine,
  sanitizeReputation,
  fetch: (...args) => fetch(...args),
  now: () => Date.now(),
  crypto: globalThis.crypto,
  engineVersion: ENGINE_VERSION,
});

wireListeners(chrome, background);
