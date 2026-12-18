// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const proxyTarget = process.env.VSERV_PROXY_TARGET || "http://127.0.0.1:7801";

export default defineConfig({
  // Relative URLs, so the same build works at / and behind a reverse proxy at /virca/.
  base: "./",
  plugins: [react(), tailwindcss()],
  resolve: {
    preserveSymlinks: true,
    dedupe: ["react", "react-dom", "@astryxdesign/core"],
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": { target: proxyTarget, changeOrigin: false },
      "/legal": { target: proxyTarget, changeOrigin: false },
      "/mcp": { target: proxyTarget, changeOrigin: false },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // dist/.vite/manifest.json lists every emitted file, including chunks loaded on demand;
    // vserv's build.rs and web-fingerprint.mjs check them against the disk.
    manifest: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/@codemirror") || id.includes("node_modules/@lezer") || id.includes("node_modules/codemirror")) {
            return "codemirror";
          }
          return undefined;
        },
      },
    },
  },
});
