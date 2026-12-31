import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the pages come from Vite and the API from the console server:
//   lab/lab.sh console --no-open     then     npm run dev
export default defineConfig({
  plugins: [react()],
  // The libraries change less often than the pages: kept apart, a browser keeps them across versions.
  build: { rollupOptions: { output: { manualChunks: { react: ["react", "react-dom", "react-router-dom"], charts: ["recharts"] } } } },
  server: { port: 5174, proxy: { "/api": "http://127.0.0.1:8790" } },
});
