// Tailwind build of the landing page: `make landing-css` writes
// cvewatcher/static/css/landing.css. Run it after changing landing.html's classes.
/** @type {import('tailwindcss').Config} */
module.exports = {
    content: { relative: true, files: ["./landing.html"] },
    theme: {
        extend: {
            // Brand colours and fonts come from the dashboard's tokens.css.
            colors: {
                brand: {
                    100: "var(--brand-100)",
                    300: "var(--brand-300)",
                    400: "var(--brand-400)",
                    600: "var(--brand-600)",
                    700: "var(--brand-700)",
                    800: "var(--brand-800)",
                    ink: "var(--brand-ink)",
                },
                ink: { 900: "var(--ink-900)", 950: "var(--ink-950)" },
            },
            fontFamily: { sans: "var(--font-sans)", mono: "var(--font-mono)" },
        },
    },
};
