"use client";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";

import { api } from "@/lib/api";

export default function SignupPage() {
  const router = useRouter();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (password !== confirmation) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    let shouldNavigate = false;
    try {
      await api("/api/v1/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ full_name: fullName, email, password }),
      });
      shouldNavigate = true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create your account.");
    } finally {
      setBusy(false);
    }
    if (shouldNavigate) router.replace("/login?registered=1");
  }

  return (
    <main className="auth-page">
      <section className="auth-panel" aria-labelledby="signup-title">
        <Link className="auth-brand" href="/" aria-label="HalluciNot home">
          <Image src="/hallucinot-logo.svg" alt="HalluciNot" width={180} height={34} priority />
        </Link>
        <h1 id="signup-title">Create your account</h1>
        <p>Your projects and reports will be private to your account.</p>
        <form className="auth-form" onSubmit={submit}>
          <label className="field" htmlFor="full-name">Full name
            <input id="full-name" className="input" type="text" autoComplete="name" required maxLength={100} value={fullName} onChange={(event) => setFullName(event.target.value)} />
          </label>
          <label className="field" htmlFor="email">Email address
            <input id="email" className="input" type="email" autoComplete="email" required maxLength={320} value={email} onChange={(event) => setEmail(event.target.value)} />
          </label>
          <label className="field" htmlFor="password">Password
            <input id="password" className="input" type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} />
            <span className="field-help">Use at least 12 characters.</span>
          </label>
          <label className="field" htmlFor="confirm-password">Confirm password
            <input id="confirm-password" className="input" type="password" autoComplete="new-password" required value={confirmation} onChange={(event) => setConfirmation(event.target.value)} />
          </label>
          {error && <p className="notice error" role="alert">{error}</p>}
          <button className="button import-button" type="submit" disabled={busy}>{busy ? "Creating account…" : "Sign up"}</button>
        </form>
        <p className="auth-switch">Already registered? <Link href="/login">Log in</Link></p>
      </section>
    </main>
  );
}
