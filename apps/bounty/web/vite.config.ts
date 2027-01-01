import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
    rollupOptions: {
      output: {
        manualChunks: {
          "vendor-react": ["react", "react-dom", "react-router-dom"],
          "vendor-crypto": ["@noble/curves", "@noble/hashes", "@noble/post-quantum", "@scure/base"],
        },
      },
    },
  },
  server: {
    port: 5175,
  },
});
