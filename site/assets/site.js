/* Phalanx site — navigation, docs state, copy buttons, footer controls. */
(function () {
  "use strict";

  const header = document.querySelector("[data-header]");
  const navToggle = document.querySelector("[data-nav-toggle]");
  const nav = document.querySelector("[data-nav]");

  function onScroll() {
    if (header) {
      header.classList.toggle("is-scrolled", window.scrollY > 8);
    }
  }

  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  if (navToggle && nav) {
    navToggle.addEventListener("click", function () {
      const open = nav.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", String(open));
    });

    nav.addEventListener("click", function (event) {
      if (event.target.closest("a")) {
        nav.classList.remove("is-open");
        navToggle.setAttribute("aria-expanded", "false");
      }
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        nav.classList.remove("is-open");
        navToggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  const docsMenu = document.querySelector("[data-docs-menu]");
  const docsSidebar = document.querySelector("[data-docs-sidebar]");
  if (docsMenu && docsSidebar) {
    docsMenu.addEventListener("click", function () {
      const open = docsSidebar.classList.toggle("is-open");
      docsMenu.setAttribute("aria-expanded", String(open));
    });

    docsSidebar.addEventListener("click", function (event) {
      if (event.target.closest("a") && window.matchMedia("(max-width: 940px)").matches) {
        docsSidebar.classList.remove("is-open");
        docsMenu.setAttribute("aria-expanded", "false");
      }
    });
  }

  const docsLinks = Array.from(
    document.querySelectorAll(".docs-sidebar a[href^='#']")
  );
  const docsSections = docsLinks
    .map(function (link) {
      const id = link.getAttribute("href").slice(1);
      return document.getElementById(id);
    })
    .filter(Boolean);

  if (docsSections.length && "IntersectionObserver" in window) {
    const byId = new Map();
    docsLinks.forEach(function (link) {
      byId.set(link.getAttribute("href").slice(1), link);
    });

    const observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (!entry.isIntersecting) return;
          docsLinks.forEach(function (link) {
            link.classList.remove("is-active");
          });
          const link = byId.get(entry.target.id);
          if (link) link.classList.add("is-active");
        });
      },
      { rootMargin: "-18% 0px -68% 0px", threshold: 0 }
    );

    docsSections.forEach(function (section) {
      observer.observe(section);
    });
  }

  document.querySelectorAll("[data-copy], .copy-btn").forEach(function (button) {
    button.addEventListener("click", async function () {
      const targetSelector = button.getAttribute("data-copy");
      const target = targetSelector
        ? document.querySelector(targetSelector)
        : button.closest(".code-card")?.querySelector("pre");
      if (!target) return;

      const text = target.innerText.replace(/\s+$/, "");
      try {
        await navigator.clipboard.writeText(text);
        const previous = button.textContent;
        button.textContent = "Copied";
        button.classList.add("is-copied");
        window.setTimeout(function () {
          button.textContent = previous;
          button.classList.remove("is-copied");
        }, 1400);
      } catch {
        button.textContent = "Copy failed";
        window.setTimeout(function () {
          button.textContent = "Copy";
        }, 1400);
      }
    });
  });

  document.querySelectorAll("[data-year]").forEach(function (node) {
    node.textContent = String(new Date().getFullYear());
  });
})();
