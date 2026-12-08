import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Builds into ../dashboard_static, which the FastAPI app (dashboard.py) serves.
// `npm run dev` proxies the API to a running dashboard / demo on :8000.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // recharts is most of the bundle; for a local console one ~200 kB gzip chunk is fine
  build: { outDir: "../dashboard_static", emptyOutDir: true, chunkSizeWarningLimit: 800 },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/healthz": "http://127.0.0.1:8000",
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
