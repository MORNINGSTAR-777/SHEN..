import React, { useEffect, useState } from "react";
import ShenMark from "./ShenMark";
import "./login.css";

export interface LoginCredentials {
  identifier: string;
  password: string;
  rememberMe: boolean;
}

interface LoginPageProps {
  onAuthenticate?: (credentials: LoginCredentials) => Promise<void>;
}

export default function LoginPage({ onAuthenticate }: LoginPageProps) {
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [fieldErrors, setFieldErrors] = useState({ identifier: "", password: "" });

  useEffect(() => {
    const previousTitle = document.title;
    document.title = "Security Analyst Portal | SHEN";
    return () => {
      document.title = previousTitle;
    };
  }, []);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");

    const nextFieldErrors = {
      identifier: identifier.trim() ? "" : "Enter your Analyst ID or email.",
      password: password ? "" : "Enter your password.",
    };
    setFieldErrors(nextFieldErrors);
    if (nextFieldErrors.identifier || nextFieldErrors.password) {
      return;
    }

    if (!onAuthenticate) {
      setNotice("Sign-in is not configured. Public dashboard access is open; continue without an account.");
      return;
    }

    setIsSubmitting(true);
    try {
      await onAuthenticate({ identifier: identifier.trim(), password, rememberMe });
    } catch {
      setError("Sign-in failed. Check your credentials or try again.");
    } finally {
      setIsSubmitting(false);
    }
  }

  function handleForgotPassword(event: React.MouseEvent<HTMLAnchorElement>) {
    event.preventDefault();
    setError("");
    setNotice("Password recovery is not configured. Contact your security administrator.");
  }

  return (
    <main className="login-page">
      <div className="login-layout">
        <header className="login-brand">
          <ShenMark className="login-brand-mark" />
          <div>
            <div className="login-brand-name">SHEN</div>
            <div className="login-brand-description">Secure Hybrid Environment Network</div>
          </div>
        </header>

        <section className="login-card" aria-labelledby="login-title">
          <div className="login-card-heading">
            <span className="login-eyebrow">SECURITY OPERATIONS</span>
            <h1 id="login-title">Security Analyst Portal</h1>
            <p>Secure access to your security operations environment.</p>
          </div>

          <div className="public-access-panel">
            <p>Public access is enabled for now. No account is required.</p>
            <a className="public-access-link" href="/">Continue to Dashboard</a>
          </div>

          <form className="login-form" noValidate onSubmit={handleSubmit}>
            <div className="login-field">
              <label htmlFor="analyst-identifier">Analyst ID / Email</label>
              <input
                autoComplete="username"
                aria-describedby={fieldErrors.identifier ? "identifier-error" : undefined}
                aria-invalid={Boolean(fieldErrors.identifier)}
                aria-required="true"
                id="analyst-identifier"
                name="identifier"
                onChange={(event) => {
                  setIdentifier(event.target.value);
                  setFieldErrors((current) => ({ ...current, identifier: "" }));
                }}
                placeholder="Enter your Analyst ID or email"
                type="text"
                value={identifier}
              />
              {fieldErrors.identifier && <span className="login-field-error" id="identifier-error">{fieldErrors.identifier}</span>}
            </div>

            <div className="login-field">
              <label htmlFor="analyst-password">Password</label>
              <div className="login-password-input">
                <input
                  autoComplete="current-password"
                  aria-describedby={fieldErrors.password ? "password-error" : undefined}
                  aria-invalid={Boolean(fieldErrors.password)}
                  aria-required="true"
                  id="analyst-password"
                  name="password"
                  onChange={(event) => {
                    setPassword(event.target.value);
                    setFieldErrors((current) => ({ ...current, password: "" }));
                  }}
                  placeholder="Enter your password"
                  type={showPassword ? "text" : "password"}
                  value={password}
                />
                <button
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  className="password-visibility-toggle"
                  onClick={() => setShowPassword((visible) => !visible)}
                  type="button"
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
              {fieldErrors.password && <span className="login-field-error" id="password-error">{fieldErrors.password}</span>}
            </div>

            <div className="login-form-options">
              <label className="remember-me">
                <input
                  checked={rememberMe}
                  onChange={(event) => setRememberMe(event.target.checked)}
                  type="checkbox"
                />
                <span>Remember Me</span>
              </label>
              <a className="forgot-password" href="#forgot-password" onClick={handleForgotPassword}>
                Forgot Password?
              </a>
            </div>

            {(error || notice) && (
              <p className={`login-feedback ${error ? "is-error" : "is-notice"}`} role={error ? "alert" : "status"}>
                {error || notice}
              </p>
            )}

            <button className="sign-in-button" disabled={isSubmitting} type="submit">
              {isSubmitting ? (
                <>
                  <span aria-hidden="true" className="login-spinner" />
                  Signing In...
                </>
              ) : (
                "Sign In"
              )}
            </button>
          </form>
        </section>

        <footer className="login-footer">Authorized Personnel Only <span aria-hidden="true">|</span> Secure Access</footer>
      </div>
    </main>
  );
}
