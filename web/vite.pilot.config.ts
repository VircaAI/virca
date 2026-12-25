// SPDX-License-Identifier: AGPL-3.0-only

// The VPILOT console (web/pilot): built into web/dist-pilot, which vpilot's build.rs embeds. VSERV
// forwards <vserv>/pilot/ (and /pilot/<n>/ for the n-th VPILOT) to it; relative URLs keep one build
// working under every such prefix and behind a path proxy.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const proxyTarget = process.env.VSERV_PROXY_TARGET || "http://127.0.0.1:7801";

export default defineConfig({
  root: "pilot",
  base: "./",
  publicDir: "../public",
  plugins: [react(), tailwindcss()],
  resolve: {
    preserveSymlinks: true,
    dedupe: ["react", "react-dom", "@astryxdesign/core"],
  },
  server: {
    host: "127.0.0.1",
    port: 5174,
    // `npm run dev:pilot` serves the console at http://127.0.0.1:5174/pilot/ against a running VSERV.
    proxy: {
      "^/pilot/(\\d+/)?api/": { target: proxyTarget, changeOrigin: false },
      "/api": { target: proxyTarget, changeOrigin: false },
    },
  },
  build: {
    outDir: "../dist-pilot",
    emptyOutDir: true,
    sourcemap: false,
    // One entry for a two-screen console; the size is shipped once inside vpilot.
    chunkSizeWarningLimit: 900,
  },
});
