// Small progressive enhancement for the static site: keep the mobile menu honest and dismissible.
const mobileNav = document.querySelector(".mobile-nav");
if (mobileNav) {
  const summary = mobileNav.querySelector("summary");
  const sync = () => summary?.setAttribute("aria-expanded", String(mobileNav.open));
  mobileNav.addEventListener("toggle", sync);
  sync();
  mobileNav.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      mobileNav.open = false;
    });
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && mobileNav.open) {
      mobileNav.open = false;
      summary?.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (mobileNav.open && event.target instanceof Node && !mobileNav.contains(event.target)) {
      mobileNav.open = false;
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 900 && mobileNav.open) mobileNav.open = false;
  });
}
