import Image from "next/image";
import Link from "next/link";
import { Activity, LayoutDashboard, LogOut, UserRound } from "lucide-react";

export function Brand({ href = "/", compact = false }: { href?: string; compact?: boolean }) {
  return <Link className={`brand-lockup${compact ? " brand-compact" : ""}`} href={href} aria-label="HalluciNot home"><Image src="/hallucinot-logo.svg" alt="HalluciNot" width={172} height={34} priority /><span>Python agent security</span></Link>;
}

export function AppSidebar({ email, busy, onLogout }: { email: string | null; busy: boolean; onLogout: () => void }) {
  return <aside className="app-sidebar"><Brand href="/dashboard"/><div className="sidebar-label">Workspace</div><nav className="sidebar-nav" aria-label="Main navigation"><Link href="/dashboard" aria-current="page"><LayoutDashboard size={18}/>Overview</Link><a href="#projects"><Activity size={18}/>Projects & scans</a><a href="#history" className="sidebar-sub-link">Scan history</a></nav><div className="sidebar-bottom"><Link className="sidebar-account" href="/account"><UserRound size={18}/><span><b>Account</b><small>{email ?? "Profile settings"}</small></span></Link><button className="sidebar-logout" onClick={onLogout} disabled={busy}><LogOut size={16}/>{busy ? "Signing out…" : "Log out"}</button></div></aside>;
}
