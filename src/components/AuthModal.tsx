import { useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import { api, setAuthToken } from '../api';
import type { User } from '../types';
import { BrandLogo } from './BrandLogo';

interface AuthModalProps {
  open: boolean;
  initialMode: 'login' | 'register' | 'bootstrap-admin';
  adminSetupRequired: boolean;
  onClose: () => void;
  onAuthenticated: (user: User) => void;
}

export function AuthModal({
  open,
  initialMode,
  adminSetupRequired,
  onClose,
  onAuthenticated,
}: AuthModalProps) {
  const [mode, setMode] = useState<'login' | 'register' | 'bootstrap-admin'>(initialMode);
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      let res: { user: User; token: string };
      if (mode === 'login') {
        res = await api.auth.login({ email, password });
      } else if (mode === 'register') {
        res = await api.auth.register({ email, fullName, password });
      } else {
        res = await api.auth.bootstrapAdmin({ email, fullName, password });
      }
      setAuthToken(res.token);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
    >
      <div className="relative w-full max-w-md rounded-xl border border-slate-800 bg-[#0B111E] p-7 animate-subtle-in">
        <button
          type="button"
          onClick={onClose}
          className="absolute right-4 top-4 rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-white"
          aria-label="Close sign in dialog"
        >
          <X className="h-4 w-4" />
        </button>

        <div className="flex items-center gap-2.5">
          <BrandLogo className="h-7 w-7" />
          <span className="font-display text-base font-bold text-white">NUBLE CY-SCANNER</span>
        </div>

        <h2 id="auth-modal-title" className="mt-5 font-display text-xl font-semibold text-white">
          {mode === 'login'
            ? 'Sign in to your workspace'
            : mode === 'register'
              ? 'Create your account'
              : 'Set up administrator account'}
        </h2>
        <p className="mt-1.5 text-sm text-slate-400">
          {mode === 'login'
            ? 'Access verified domains, live security scans, and PDF reports.'
            : mode === 'register'
              ? 'Verify domain ownership and launch deterministic security assessments.'
              : 'First-run setup: claim the initial administrator account. This locks once created.'}
        </p>

        <div className="mt-5 flex items-center gap-1 rounded-lg bg-[#05070B] p-1 border border-slate-800">
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setError(null);
            }}
            className={`flex-1 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              mode === 'login' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('register');
              setError(null);
            }}
            className={`flex-1 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              mode === 'register' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Create Account
          </button>
          {adminSetupRequired && (
            <button
              type="button"
              onClick={() => {
                setMode('bootstrap-admin');
                setError(null);
              }}
              className={`flex-1 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mode === 'bootstrap-admin' ? 'bg-blue-600 text-white' : 'text-blue-400 hover:text-blue-300'
              }`}
            >
              Admin Setup
            </button>
          )}
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {mode !== 'login' && (
            <div>
              <label htmlFor="auth-name" className="block text-xs font-medium text-slate-300">
                Full name
              </label>
              <input
                id="auth-name"
                type="text"
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Alex Rivera"
                className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300">
              Email address
            </label>
            <input
              id="auth-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@company.com"
              className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={mode === 'login' ? 1 : 8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={mode === 'login' ? 'Enter password' : 'Minimum 8 characters'}
              className="mt-1.5 w-full rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {error && (
            <p className="rounded-md border border-red-900/70 bg-red-950/40 px-3 py-2 text-xs text-red-300">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60"
          >
            {loading
              ? 'Please wait...'
              : mode === 'login'
                ? 'Sign In'
                : mode === 'register'
                  ? 'Create Account'
                  : 'Create Administrator'}
          </button>
        </form>
      </div>
    </div>
  );
}
