import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The server serves the build under /ui. In development, run the server on
// :8080 and `npm run dev`; API and login calls are proxied.
const backend = process.env.OAUTHZ_DEV_BACKEND ?? "http://localhost:8080";

export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false, chunkSizeWarningLimit: 900 },
  server: {
    proxy: {
      "/api": { target: backend, changeOrigin: false },
      "/login": { target: backend, changeOrigin: false },
      "/oauth": { target: backend, changeOrigin: false },
      "/.well-known": { target: backend, changeOrigin: false },
    },
  },
});
