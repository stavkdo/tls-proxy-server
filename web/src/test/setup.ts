import "@testing-library/jest-dom/vitest";

// jsdom lacks ResizeObserver (used by useElementSize in api.ts)
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= ResizeObserverStub as unknown as typeof ResizeObserver;
