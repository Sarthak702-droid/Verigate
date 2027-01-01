import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "var(--font-inter)",
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: [
          "var(--font-mono)",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
      colors: {
        canvas: "var(--vg-canvas)",
        surface: "var(--vg-surface)",
        elevated: "var(--vg-elevated)",
        subtle: "var(--vg-subtle)",
        line: "var(--vg-line)",
        "line-strong": "var(--vg-line-strong)",
        ink: "var(--vg-ink)",
        "ink-muted": "var(--vg-ink-muted)",
        "ink-subtle": "var(--vg-ink-subtle)",
        brand: {
          DEFAULT: "#2563EB",
          hover: "#1D4ED8",
        },
      },
    },
  },
  plugins: [],
};

export default config;
