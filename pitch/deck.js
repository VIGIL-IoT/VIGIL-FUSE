(() => {
  "use strict";

  const slides = Array.from(document.querySelectorAll(".slide"));
  const currentLabel = document.getElementById("current-slide");
  const totalLabel = document.getElementById("slide-total");
  const progress = document.getElementById("progress");
  const previous = document.getElementById("previous");
  const next = document.getElementById("next");
  const fullscreen = document.getElementById("fullscreen");
  let activeIndex = 0;
  let touchStart = null;

  if (!slides.length) return;

  totalLabel.textContent = String(slides.length);

  function indexFromHash() {
    const match = window.location.hash.match(/^#slide-(\d+)$/);
    if (!match) return 0;
    return Math.max(0, Math.min(slides.length - 1, Number(match[1]) - 1));
  }

  function showSlide(index, updateHash = true) {
    activeIndex = Math.max(0, Math.min(slides.length - 1, index));
    window.scrollTo(0, 0);
    slides.forEach((slide, slideIndex) => {
      const active = slideIndex === activeIndex;
      slide.classList.toggle("active", active);
      slide.setAttribute("aria-hidden", String(!active));
      slide.inert = !active;
    });

    currentLabel.textContent = String(activeIndex + 1);
    progress.style.width = ((activeIndex + 1) / slides.length * 100) + "%";
    previous.disabled = activeIndex === 0;
    next.disabled = activeIndex === slides.length - 1;

    if (updateHash) {
      const suffix = "#slide-" + (activeIndex + 1);
      window.history.replaceState(null, "", window.location.pathname + window.location.search + suffix);
    }
  }

  function moveBy(offset) {
    showSlide(activeIndex + offset);
  }

  previous.addEventListener("click", () => moveBy(-1));
  next.addEventListener("click", () => moveBy(1));

  document.addEventListener("keydown", (event) => {
    const target = event.target;
    if (target instanceof Element && target.closest("a, button, input, textarea, select, [contenteditable='true']")) return;

    if (event.key === "ArrowRight" || event.key === "PageDown" || event.key === " ") {
      event.preventDefault();
      moveBy(1);
    } else if (event.key === "ArrowLeft" || event.key === "PageUp" || event.key === "Backspace") {
      event.preventDefault();
      moveBy(-1);
    } else if (event.key === "Home") {
      event.preventDefault();
      showSlide(0);
    } else if (event.key === "End") {
      event.preventDefault();
      showSlide(slides.length - 1);
    }
  });

  window.addEventListener("hashchange", () => showSlide(indexFromHash(), false));

  document.getElementById("presentation").addEventListener("touchstart", (event) => {
    const target = event.target;
    if (target instanceof Element && target.closest("a, button")) {
      touchStart = null;
      return;
    }
    const touch = event.changedTouches[0];
    touchStart = { x: touch.clientX, y: touch.clientY };
  }, { passive: true });

  document.getElementById("presentation").addEventListener("touchend", (event) => {
    if (!touchStart) return;
    const touch = event.changedTouches[0];
    const deltaX = touch.clientX - touchStart.x;
    const deltaY = touch.clientY - touchStart.y;
    touchStart = null;
    if (Math.abs(deltaX) > 55 && Math.abs(deltaX) > Math.abs(deltaY) * 1.25) {
      moveBy(deltaX < 0 ? 1 : -1);
    }
  }, { passive: true });

  fullscreen.addEventListener("click", async () => {
    try {
      if (!document.fullscreenElement) await document.documentElement.requestFullscreen();
      else await document.exitFullscreen();
    } catch {
      fullscreen.title = "Full screen is unavailable in this browser";
    }
  });

  document.addEventListener("fullscreenchange", () => {
    const isFullscreen = Boolean(document.fullscreenElement);
    fullscreen.setAttribute("aria-label", isFullscreen ? "Exit full screen" : "Enter full screen");
    fullscreen.textContent = isFullscreen ? "Exit full screen" : "Full screen";
  });

  showSlide(indexFromHash(), false);
  window.addEventListener("load", () => window.scrollTo(0, 0), { once: true });
})();
