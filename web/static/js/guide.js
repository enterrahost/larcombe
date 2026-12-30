/*
 * Larcombe first-run guide tour.
 *
 * One external script loaded with `defer` on every page. The steps are static
 * definitions in the hidden `[data-lc-tour-steps]` list in the base template;
 * this script only copies their text into the dialog, highlights the matching
 * page region and manages keyboard focus. It never builds HTML from data and
 * uses only textContent for step titles and bodies.
 */
(function () {
  "use strict";

  var STORAGE_KEY = "larcombe.tour.dashboard.v1";
  var HIGHLIGHT_CLASS = "lc-tour-highlight";

  function all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function findTarget(selector) {
    if (!selector) {
      return null;
    }
    try {
      return document.querySelector(selector);
    } catch (error) {
      return null;
    }
  }

  function storageDone() {
    try {
      return window.localStorage.getItem(STORAGE_KEY) === "done";
    } catch (error) {
      return false;
    }
  }

  function markDone() {
    try {
      window.localStorage.setItem(STORAGE_KEY, "done");
    } catch (error) {
      /* Private browsing or disabled storage: the tour still opens manually. */
    }
  }

  function tourRequested() {
    try {
      var params = new URLSearchParams(window.location.search);
      return params.get("tour") === "1";
    } catch (error) {
      return /[?&]tour=1(?:&|$)/.test(window.location.search);
    }
  }

  function stripTourParam() {
    if (!window.history || typeof window.history.replaceState !== "function") {
      return;
    }
    try {
      var url = new URL(window.location.href);
      if (url.searchParams.get("tour") !== "1") {
        return;
      }
      url.searchParams.delete("tour");
      window.history.replaceState(
        null,
        "",
        url.pathname + (url.search ? url.search : "") + url.hash
      );
    } catch (error) {
      /* Leaving the query string in place is harmless. */
    }
  }

  function init() {
    var overlay = document.querySelector("[data-lc-tour-overlay]");
    var dialog = overlay ? overlay.querySelector("[data-lc-tour-dialog]") : null;
    if (!overlay || !dialog) {
      return;
    }
    var progress = dialog.querySelector("[data-lc-tour-progress]");
    var titleNode = dialog.querySelector("#lc-tour-title");
    var bodyNode = dialog.querySelector("#lc-tour-body");
    var skipButton = dialog.querySelector("[data-lc-tour-skip]");
    var backButton = dialog.querySelector("[data-lc-tour-back]");
    var nextButton = dialog.querySelector("[data-lc-tour-next]");
    var backdrop = overlay.querySelector("[data-lc-tour-backdrop]");
    if (!titleNode || !bodyNode || !nextButton || !skipButton || !backButton) {
      return;
    }

    var definitions = all("[data-lc-tour-step]").map(function (node) {
      return {
        target: node.getAttribute("data-lc-tour-target") || "",
        title: node.getAttribute("data-lc-tour-title") || "",
        body: node.getAttribute("data-lc-tour-body") || ""
      };
    });

    var steps = [];
    var index = 0;
    var isOpen = false;
    var previousFocus = null;

    function activeSteps() {
      return definitions.filter(function (step) {
        return !step.target || findTarget(step.target) !== null;
      });
    }

    function clearHighlight() {
      all("." + HIGHLIGHT_CLASS).forEach(function (node) {
        node.classList.remove(HIGHLIGHT_CLASS);
      });
    }

    function highlight(step) {
      clearHighlight();
      var target = findTarget(step.target);
      if (!target) {
        return;
      }
      target.classList.add(HIGHLIGHT_CLASS);
      var reduceMotion =
        window.matchMedia &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      target.scrollIntoView({
        block: "center",
        inline: "nearest",
        behavior: reduceMotion ? "auto" : "smooth"
      });
    }

    function render() {
      var step = steps[index];
      if (!step) {
        return;
      }
      if (progress) {
        progress.textContent = "Step " + (index + 1) + " of " + steps.length;
      }
      titleNode.textContent = step.title;
      bodyNode.textContent = step.body;
      backButton.hidden = index === 0;
      skipButton.hidden = false;
      nextButton.textContent = index === steps.length - 1 ? "Finish" : "Next";
      highlight(step);
    }

    function focusableInDialog() {
      return all(
        "button:not([disabled]):not([hidden]), a[href], [tabindex]:not([tabindex='-1'])",
        dialog
      ).filter(function (node) {
        return node.offsetParent !== null;
      });
    }

    function onKeydown(event) {
      if (!isOpen) {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        close(true);
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      var focusable = focusableInDialog();
      if (!focusable.length) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      var first = focusable[0];
      var last = focusable[focusable.length - 1];
      var active = document.activeElement;
      var inside =
        active && dialog.contains(active) && active.offsetParent !== null;
      if (event.shiftKey) {
        if (active === first || active === dialog || !inside) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || active === dialog || !inside) {
        /* Forward Tab from the last control, the dialog itself, or outside
           the dialog (for example after focus dropped to the page) wraps back
           to the first control so focus never reaches content behind the modal. */
        event.preventDefault();
        first.focus();
      }
    }

    function ensureFocusInside() {
      var active = document.activeElement;
      var inside =
        active && dialog.contains(active) && active.offsetParent !== null;
      if (inside) {
        return;
      }
      if (!nextButton.hidden && nextButton.offsetParent !== null) {
        nextButton.focus();
      } else {
        dialog.focus();
      }
    }

    function close(mark) {
      if (!isOpen) {
        return;
      }
      isOpen = false;
      clearHighlight();
      overlay.hidden = true;
      document.removeEventListener("keydown", onKeydown);
      if (mark) {
        markDone();
      }
      if (previousFocus && typeof previousFocus.focus === "function") {
        try {
          previousFocus.focus();
        } catch (error) {
          /* The element that opened the tour may no longer exist. */
        }
      }
    }

    function open() {
      steps = activeSteps();
      if (!steps.length) {
        return;
      }
      index = 0;
      previousFocus = document.activeElement;
      overlay.hidden = false;
      isOpen = true;
      render();
      document.addEventListener("keydown", onKeydown);
      dialog.focus();
    }

    function goNext() {
      if (index >= steps.length - 1) {
        close(true);
        return;
      }
      index += 1;
      render();
      ensureFocusInside();
    }

    function goBack() {
      if (index <= 0) {
        return;
      }
      index -= 1;
      render();
      /* When Back is hidden on the first step, or focus dropped to the page,
         put focus back on a control inside the dialog rather than the body. */
      ensureFocusInside();
    }

    skipButton.addEventListener("click", function () {
      close(true);
    });
    backButton.addEventListener("click", goBack);
    nextButton.addEventListener("click", goNext);
    if (backdrop) {
      backdrop.addEventListener("click", function () {
        close(true);
      });
    }

    all('[data-lc-action="start-tour"]').forEach(function (control) {
      control.addEventListener("click", function (event) {
        event.preventDefault();
        open();
      });
    });

    var requested = tourRequested();
    if (requested) {
      open();
      stripTourParam();
      return;
    }
    var page = document.body ? document.body.getAttribute("data-lc-page") : "";
    if (page === "dashboard" && !storageDone()) {
      open();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
