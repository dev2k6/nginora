import { StrictMode } from "react";
import { renderToString } from "react-dom/server";
import { App } from "./App";

/** Pre-renders the dashboard shell so the served HTML already contains every section. */
export function render(): string {
  return renderToString(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
