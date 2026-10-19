import { useEffect, useState } from "react";

// Light/dark preference: remembered per browser (a convenience only, safe to lose).
function read() {
  try {
    return localStorage.getItem("sp_theme");
  } catch {
    return null;
  }
}

export function initialTheme() {
  const saved = read();
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function applyTheme(t) {
  document.documentElement.dataset.theme = t;
}

export function useTheme() {
  const [theme, setTheme] = useState(initialTheme);
  useEffect(() => {
    applyTheme(theme);
    try {
      localStorage.setItem("sp_theme", theme);
    } catch {
      /* private mode */
    }
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "dark" ? "light" : "dark"))];
}
