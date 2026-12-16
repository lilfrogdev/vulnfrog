import { fileURLToPath, URL } from "node:url";
import { defineConfig } from "astro/config";
import react from "@astrojs/react";
import { satteri } from "@astrojs/markdown-satteri";
import tailwindcss from "@tailwindcss/vite";
import { createDocsLinkRewriterPlugin } from "./src/lib/docs-links.ts";

export default defineConfig({
  site: "https://vulnfrog.com",
  output: "static",
  integrations: [react()],
  markdown: {
    processor: satteri({
      hastPlugins: [createDocsLinkRewriterPlugin()],
    }),
    shikiConfig: {
      themes: {
        light: "github-light",
        dark: "github-dark",
      },
      defaultColor: false,
      wrap: false,
    },
  },
  vite: {
    plugins: [tailwindcss()],
    resolve: {
      alias: {
        "@": fileURLToPath(new URL("./src", import.meta.url)),
      },
    },
  },
});
