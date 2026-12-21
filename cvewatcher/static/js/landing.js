// The landing page's only script: a file, not inline, so the page can have
// the same Content-Security-Policy as the dashboard (script-src 'self').

// In-page links scroll smoothly, unless the user asked for reduced motion.
document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
    anchor.addEventListener("click", (event) => {
        const target = document.getElementById(anchor.getAttribute("href").slice(1));
        if (!target) return;
        event.preventDefault();
        const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        target.scrollIntoView({ behavior: reduce ? "auto" : "smooth" });
    });
});
