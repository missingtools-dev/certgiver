import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false, chunkSizeWarningLimit: 1000 },
  server: {
    proxy: {
      "/api": { target: "https://localhost:8443", changeOrigin: true, secure: false },
    },
  },
});
