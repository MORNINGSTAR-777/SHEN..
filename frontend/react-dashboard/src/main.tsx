import React, { lazy, Suspense } from "react";
import ReactDOM from "react-dom/client";
import "./theme.css";

const isLoginRoute = window.location.pathname.replace(/\/+$/, "") === "/login";
const RootPage = lazy(() => (isLoginRoute ? import("./LoginPage") : import("./App")));

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Suspense fallback={<div style={{ minHeight: "100vh", backgroundColor: "#171717" }} />}>
      <RootPage />
    </Suspense>
  </React.StrictMode>,
);
