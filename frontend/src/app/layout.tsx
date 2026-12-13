import type { Metadata } from "next";
import { cookies } from "next/headers";
import { Geist } from "next/font/google";
import "./globals.css";

export const instant = false;

const geist = Geist({ subsets: ["latin"], variable: "--font-geist" });

export const metadata: Metadata = {
  title: "HalluciNot · AI agent code auditor",
  description: "Static source analysis for Python AI agent projects.",
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const cookieStore = await cookies();
  const savedTheme = cookieStore.get("hallucinot-theme")?.value;
  const initialTheme = savedTheme === "light" || savedTheme === "dark" ? savedTheme : "system";

  return (
    <html lang="en" data-theme={initialTheme}>
      <body className={geist.variable}>{children}</body>
    </html>
  );
}
