import { useState } from 'react';
import { Menu, X } from 'lucide-react';
import type { User } from '../types';
import { BrandLogo } from './BrandLogo';

export type AppView = 'landing' | 'dashboard' | 'live-scan' | 'history' | 'admin';

interface NavbarProps {
  currentView: AppView;
  user: User | null;
  onNavigate: (view: AppView) => void;
  onOpenAuth: (mode: 'login' | 'register' | 'bootstrap-admin') => void;
  onLogout: () => void;
}

export function Navbar({ currentView, user, onNavigate, onOpenAuth, onLogout }: NavbarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems: Array<{ label: string; view: AppView; visible: boolean }> = [
    { label: 'Overview', view: 'landing', visible: true },
    { label: 'Dashboard', view: 'dashboard', visible: Boolean(user) },
    { label: 'History', view: 'history', visible: Boolean(user) },
    { label: 'Live Scan', view: 'live-scan', visible: Boolean(user) },
    { label: 'Admin', view: 'admin', visible: user?.role === 'ADMIN' },
  ];

  const handleNav = (view: AppView) => {
    setMobileOpen(false);
    onNavigate(view);
  };

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#05070B]/90 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-8 px-6">
        {/* Zone 1: Single-line Brand Title */}
        <button
          type="button"
          onClick={() => handleNav('landing')}
          className="flex shrink-0 items-center gap-2.5 whitespace-nowrap text-left font-display text-[17px] font-bold tracking-tight text-white focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-500"
        >
          <BrandLogo className="h-7 w-7 shrink-0" />
          <span>NUBLE CY-SCANNER</span>
        </button>

        {/* Zone 2: Clean single-line navigation links */}
        <nav className="hidden items-center gap-7 md:flex" aria-label="Primary navigation">
          {user ? (
            navItems
              .filter((i) => i.visible)
              .map((item) => (
                <button
                  key={item.view}
                  type="button"
                  onClick={() => handleNav(item.view)}
                  className={`shrink-0 whitespace-nowrap text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-500 ${
                    currentView === item.view
                      ? 'text-white underline decoration-blue-500 decoration-2 underline-offset-8'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {item.label}
                </button>
              ))
          ) : (
            <>
              <a
                href="#how-it-works"
                onClick={() => handleNav('landing')}
                className="shrink-0 whitespace-nowrap text-sm font-medium text-slate-400 transition-colors hover:text-white"
              >
                How It Works
              </a>
              <a
                href="#security-checks"
                onClick={() => handleNav('landing')}
                className="shrink-0 whitespace-nowrap text-sm font-medium text-slate-400 transition-colors hover:text-white"
              >
                Security Checks
              </a>
              <a
                href="#sample-report"
                onClick={() => handleNav('landing')}
                className="shrink-0 whitespace-nowrap text-sm font-medium text-slate-400 transition-colors hover:text-white"
              >
                Sample Report
              </a>
              <a
                href="#faq"
                onClick={() => handleNav('landing')}
                className="shrink-0 whitespace-nowrap text-sm font-medium text-slate-400 transition-colors hover:text-white"
              >
                FAQ
              </a>
            </>
          )}
        </nav>

        {/* Zone 3: Single primary action */}
        <div className="hidden shrink-0 items-center gap-4 md:flex">
          {user ? (
            <button
              type="button"
              onClick={onLogout}
              className="shrink-0 whitespace-nowrap rounded-md border border-slate-700 bg-slate-900/70 px-4 py-2 text-xs font-semibold text-slate-200 transition-colors hover:border-slate-500 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500"
            >
              Sign Out
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onOpenAuth('login')}
              className="shrink-0 whitespace-nowrap rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
            >
              Sign In
            </button>
          )}
        </div>

        {/* Mobile menu button */}
        <button
          type="button"
          onClick={() => setMobileOpen((prev) => !prev)}
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md text-slate-300 hover:bg-slate-800 hover:text-white md:hidden"
          aria-label="Toggle navigation menu"
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {mobileOpen && (
        <div className="border-t border-slate-800 bg-[#0B111E] px-6 py-4 md:hidden">
          <div className="flex flex-col gap-3">
            {user ? (
              navItems
                .filter((i) => i.visible)
                .map((item) => (
                  <button
                    key={item.view}
                    type="button"
                    onClick={() => handleNav(item.view)}
                    className={`py-2 text-left text-sm font-medium ${
                      currentView === item.view ? 'text-blue-400' : 'text-slate-300'
                    }`}
                  >
                    {item.label}
                  </button>
                ))
            ) : (
              <>
                <a href="#how-it-works" onClick={() => setMobileOpen(false)} className="py-2 text-sm text-slate-300">
                  How It Works
                </a>
                <a href="#security-checks" onClick={() => setMobileOpen(false)} className="py-2 text-sm text-slate-300">
                  Security Checks
                </a>
                <a href="#sample-report" onClick={() => setMobileOpen(false)} className="py-2 text-sm text-slate-300">
                  Sample Report
                </a>
                <a href="#faq" onClick={() => setMobileOpen(false)} className="py-2 text-sm text-slate-300">
                  FAQ
                </a>
              </>
            )}
            <div className="pt-2 border-t border-slate-800">
              {user ? (
                <button
                  type="button"
                  onClick={() => {
                    setMobileOpen(false);
                    onLogout();
                  }}
                  className="w-full rounded-md border border-slate-700 px-4 py-2.5 text-sm font-semibold text-white"
                >
                  Sign Out
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setMobileOpen(false);
                    onOpenAuth('login');
                  }}
                  className="w-full rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white"
                >
                  Sign In
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
