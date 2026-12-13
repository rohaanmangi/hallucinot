"use client";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";

import { api } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    let shouldNavigate = false;
    try {
      await api("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      shouldNavigate = true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign in.");
    } finally {
      setBusy(false);
    }
    if (shouldNavigate) router.replace("/dashboard");
  }

  return (
    <main className="auth-page">
      <section className="auth-panel" aria-labelledby="login-title">
        <Link className="auth-brand" href="/" aria-label="HalluciNot home">
          <Image src="/hallucinot-logo.svg" alt="HalluciNot" width={180} height={34} priority />
        </Link>
        <h1 id="login-title">Welcome back</h1>
        <p>Sign in to view your projects and security reviews.</p>
        <form className="auth-form" onSubmit={submit}>
          <label className="field" htmlFor="email">Email address
            <input id="email" className="input" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
          </label>
          <label className="field" htmlFor="password">Password
            <input id="password" className="input" type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} />
          </label>
          {error && <p className="notice error" role="alert">{error}</p>}
          <button className="button import-button" type="submit" disabled={busy}>{busy ? "Signing in…" : "Log in"}</button>
        </form>
        <p className="auth-switch">New to HalluciNot? <Link href="/signup">Create an account</Link></p>
      </section>
    </main>
  );
}
