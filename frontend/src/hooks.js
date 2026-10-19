import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";

/** Load data from the API when the component mounts or `deps` change; optional polling. */
export function useApi(path, { params, deps = [], pollMs, enabled = true } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(enabled);
  const paramsKey = JSON.stringify(params || {});
  const first = useRef(true);

  const load = useCallback(
    async (silent = false) => {
      if (!enabled || !path) return;
      if (!silent) setLoading(true);
      try {
        const d = await api(path, { params });
        setData(d);
        setError(null);
      } catch (e) {
        setError(e);
      } finally {
        setLoading(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [path, paramsKey, enabled, ...deps]
  );

  useEffect(() => {
    load(!first.current && data !== null);
    first.current = false;
    if (!pollMs) return undefined;
    const t = setInterval(() => load(true), pollMs);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load, pollMs]);

  return { data, error, loading, reload: load, setData };
}
