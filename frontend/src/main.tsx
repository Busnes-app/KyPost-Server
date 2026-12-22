import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router";
import { App } from "./App";
import { captureHandoffFragment, sweepExpiredSeeds } from "./lib/hostedKeyring";
import { applyStoredTheme } from "./theme";
import { watchForUpdate } from "./ky-ui/update.js";
import { APP_NAME } from "./brand";
import "./styles.css";
import "./ky-ui/tokens.css";
import "./ky-ui/shell.css";
import "./ky-ui/navigation.css";
import "./ky-ui/appearance.css";
import "./ky-ui/appearance-themes.css";

// Before the router mounts, so `#kh=` never reaches a route, a link or a log.
captureHandoffFragment();
void sweepExpiredSeeds();
applyStoredTheme();
watchForUpdate({ name: APP_NAME });

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js");
  });
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </React.StrictMode>
);
