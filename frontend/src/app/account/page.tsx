"use client";

import Image from "next/image";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";

type Account = { full_name: string; email: string };

export default function AccountPage() {
  const router = useRouter();
  const [account, setAccount] = useState<Account | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void api<Account>("/api/v1/auth/me")
      .then(setAccount)
      .catch((reason: unknown) => {
        if (reason instanceof Error) setError(reason.message);
        router.replace("/login");
      });
  }, [router]);

  async function logout() {
    setBusy(true);
    let shouldNavigate = false;
    try {
      await api<void>("/api/v1/auth/logout", { method: "POST" });
      shouldNavigate = true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign out.");
    } finally {
      setBusy(false);
    }
    if (shouldNavigate) router.replace("/login");
  }

  return (
    <main className="auth-page">
      <section className="auth-panel account-panel">
        <Link className="auth-brand" href="/dashboard" aria-label="HalluciNot dashboard">
          <Image src="/hallucinot-logo.svg" alt="HalluciNot" width={180} height={34} priority />
        </Link>
        <h1>Your account</h1>
        {account ? <dl className="account-details"><div><dt>Name</dt><dd>{account.full_name}</dd></div><div><dt>Email</dt><dd>{account.email}</dd></div></dl> : <p>Loading account…</p>}
        {error && <p className="notice error" role="alert">{error}</p>}
        <button className="button secondary" type="button" disabled={busy || !account} onClick={() => void logout()}>{busy ? "Signing out…" : "Log out"}</button>
        <p className="auth-switch"><Link href="/dashboard">Return to dashboard</Link></p>
      </section>
    </main>
  );
}
