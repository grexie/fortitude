/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          '"Inter"',
          '"Segoe UI"',
          "Helvetica",
          "Arial",
          "sans-serif",
        ],
        mono: [
          "ui-monospace",
          '"SF Mono"',
          '"JetBrains Mono"',
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
      colors: {
        brand: {
          50: "#f5f2fc",
          100: "#ece6f9",
          200: "#d8ccf3",
          300: "#bda8e8",
          400: "#8c6bd1",
          500: "#4e2a9e",
          600: "#4e2a9e",
          700: "#3b1e7a",
          800: "#2e175f",
          900: "#211045",
          950: "#14092c",
        },
      },
      boxShadow: {
        card: "none",
        overview: "none",
      },
    },
  },
  plugins: [],
};
