'use client'

import { Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import Link from 'next/link'
import Image from 'next/image'
import { useLocale, useTranslations } from 'next-intl'
import { Loader2 } from 'lucide-react'
import {
  checkoutNavigationHref,
  getSelectedPlan,
} from '@/lib/checkout-navigation'
import { useAuthStore } from '@/store/auth'
import { PageLoading } from '@/components/ui/page-loading'

const LANGUAGES = [
  'en',
  'es',
  'fr',
  'pt',
  'de',
  'it',
  'pl',
  'nl',
  'ro',
  'ru',
  'tr',
  'sv',
  'da',
  'fi',
  'hr',
] as const

type LanguageCode = (typeof LANGUAGES)[number]

interface PendingOidcData {
  email: string
  suggested_username: string
  suggested_display_name: string
  provider_name: string
  has_invite: boolean
  plan: 'monthly' | 'yearly' | null
}

function OidcCompleteForm() {
  const t = useTranslations('auth.oidcComplete')
  const tRegister = useTranslations('auth.register')
  const tLang = useTranslations('languages')
  const tCommon = useTranslations('common')
  const currentLocale = useLocale()
  const router = useRouter()
  const searchParams = useSearchParams()
  const queryPlan = getSelectedPlan(searchParams.get('plan'))
  const startSession = useAuthStore((s) => s.startSession)

  const defaultNative: LanguageCode = (LANGUAGES as readonly string[]).includes(
    currentLocale
  )
    ? (currentLocale as LanguageCode)
    : 'en'

  const [pending, setPending] = useState<PendingOidcData | null>(null)
  const [loadingPending, setLoadingPending] = useState(true)
  const [expired, setExpired] = useState(false)
  const [loadFailed, setLoadFailed] = useState(false)

  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [nativeLanguage, setNativeLanguage] =
    useState<LanguageCode>(defaultNative)
  const [termsAccepted, setTermsAccepted] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const activeRequest = useRef<AbortController | null>(null)

  useEffect(() => () => activeRequest.current?.abort(), [])

  const fetchPending = useCallback(async () => {
    activeRequest.current?.abort()
    const controller = new AbortController()
    activeRequest.current = controller
    setLoadingPending(true)
    setExpired(false)
    setLoadFailed(false)
    try {
      const res = await fetch('/api/auth/oidc/pending', {
        credentials: 'include',
        signal: controller.signal,
      })
      if (controller.signal.aborted) return
      if (res.status === 404) {
        setExpired(true)
        return
      }
      if (!res.ok) {
        setLoadFailed(true)
        return
      }
      const data: PendingOidcData = await res.json()
      if (controller.signal.aborted) return
      setPending(data)
      setUsername(data.suggested_username)
      setDisplayName(data.suggested_display_name)
    } catch {
      if (!controller.signal.aborted) setLoadFailed(true)
    } finally {
      if (!controller.signal.aborted) setLoadingPending(false)
    }
  }, [])

  useEffect(() => {
    void fetchPending()
  }, [fetchPending])

  const effectivePlan = pending?.plan ?? queryPlan
  const providerName = pending?.provider_name ?? ''

  const handleSubmit = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault()
      setError('')
      if (!termsAccepted) {
        setError(tRegister('termsRequired'))
        return
      }
      if (!/^[a-zA-Z0-9._\s-]+$/.test(username)) {
        setError(tRegister('invalidUsernameChars'))
        return
      }
      const sanitizedUsername = username.replace(/\s+/g, '_').toLowerCase()
      if (sanitizedUsername.length < 3 || sanitizedUsername.length > 50) {
        setError(tRegister('invalidUsernameChars'))
        return
      }

      setSubmitting(true)
      activeRequest.current?.abort()
      const controller = new AbortController()
      activeRequest.current = controller
      const sessionVersion = useAuthStore.getState().sessionVersion
      const obsolete = () =>
        controller.signal.aborted ||
        useAuthStore.getState().sessionVersion !== sessionVersion

      try {
        const res = await fetch('/api/auth/oidc/complete', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: sanitizedUsername,
            display_name: displayName.trim() || sanitizedUsername,
            native_language: nativeLanguage,
            terms_accepted: true,
          }),
          signal: controller.signal,
        })
        if (!res.ok) {
          const data = await res.json().catch(() => ({}))
          if (obsolete()) return
          if (res.status === 404) {
            setExpired(true)
            return
          }
          let msg = tRegister('error')
          if (typeof data?.detail === 'string') {
            if (data.detail === 'Username already taken') {
              msg = tRegister('usernameTaken')
            } else if (data.detail === 'Email already taken') {
              msg = tRegister('emailTaken')
            } else if (data.detail === 'Account already registered') {
              msg = t('alreadyRegistered', { provider: providerName })
            } else if (data.detail === 'Registration is closed') {
              msg = tRegister('registrationClosed')
            } else if (data.detail === 'Invalid or expired invite') {
              msg = tRegister('invalidInvite')
            } else if (data.detail === 'Email domain not allowed') {
              msg = tRegister('invalidEmail')
            }
          }
          setError(msg)
          return
        }
        const data = await res.json()
        if (obsolete()) return
        startSession(data.access_token)
        router.push(checkoutNavigationHref('/onboarding', effectivePlan))
      } catch {
        if (!obsolete()) setError(tRegister('error'))
      } finally {
        if (!obsolete()) setSubmitting(false)
      }
    },
    [
      username,
      displayName,
      nativeLanguage,
      termsAccepted,
      effectivePlan,
      providerName,
      router,
      startSession,
      t,
      tRegister,
    ]
  )

  if (loadingPending) return <PageLoading />

  if (expired || loadFailed || !pending) {
    return (
      <div className="bg-fl-bg flex min-h-screen items-center justify-center px-4">
        <div className="w-full max-w-sm">
          <div className="mb-10 flex flex-col items-center">
            <Image
              src="/logo.png"
              alt="FreeLingo"
              width={100}
              height={100}
              className="mb-4"
            />
            <h1 className="text-fl-fg font-code text-xl font-bold tracking-widest uppercase">
              FreeLingo
            </h1>
            <p className="text-fl-caption text-fl-muted-2 mt-1 font-mono tracking-widest uppercase">
              {tCommon('tagline')}
            </p>
          </div>
          <div className="border-fl-border bg-fl-surface border p-8">
            <div className="border-fl-border mb-6 flex items-center gap-2 border-b pb-4">
              <span className="text-fl-label text-fl-muted-2">●</span>
              <span className="text-fl-muted-2 font-mono text-xs tracking-widest uppercase">
                {t('title')}
              </span>
            </div>
            <p className="border-fl-border bg-fl-bg text-fl-muted-1 mb-5 border px-4 py-4 text-center font-mono text-xs leading-relaxed">
              {expired ? t('expired') : t('loadError')}
            </p>
            {loadFailed && (
              <button
                type="button"
                onClick={() => void fetchPending()}
                className="border-fl-border text-fl-muted-1 hover:border-fl-border-2 hover:text-fl-fg mb-3 block w-full border py-3 text-center font-mono text-xs tracking-widest uppercase transition-colors"
              >
                {tCommon('retry')}
              </button>
            )}
            <Link
              href={checkoutNavigationHref('/login', effectivePlan)}
              className="bg-fl-accent text-fl-accent-fg hover:bg-fl-accent/90 block py-3 text-center font-mono text-sm font-bold tracking-widest uppercase transition-colors"
            >
              {tRegister('login')}
            </Link>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="bg-fl-bg flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-10 flex flex-col items-center">
          <Image
            src="/logo.png"
            alt="FreeLingo"
            width={100}
            height={100}
            className="mb-4"
          />
          <h1 className="text-fl-fg font-code text-xl font-bold tracking-widest uppercase">
            FreeLingo
          </h1>
          <p className="text-fl-caption text-fl-muted-2 mt-1 font-mono tracking-widest uppercase">
            {tCommon('tagline')}
          </p>
        </div>

        <div className="border-fl-border bg-fl-surface border p-8">
          <div className="border-fl-border mb-6 flex items-center gap-2 border-b pb-4">
            <span className="text-fl-label text-fl-muted-2">●</span>
            <span className="text-fl-muted-2 font-mono text-xs tracking-widest uppercase">
              {t('title')}
            </span>
            {pending.has_invite && (
              <span className="text-fl-hint text-fl-muted-1 ml-auto font-mono tracking-widest uppercase">
                {tRegister('inviteActive')}
              </span>
            )}
          </div>

          <p className="text-fl-muted-2 mb-5 font-mono text-xs leading-relaxed">
            {t('description', { provider: pending.provider_name })}
          </p>

          {error && (
            <div className="border-fl-error/40 text-fl-error mb-5 border px-4 py-3 font-mono text-xs tracking-wide">
              ✕ {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="oidc-email"
                className="text-fl-muted-2 mb-2 block font-mono text-xs tracking-widest uppercase"
              >
                {tRegister('email')}
              </label>
              <input
                id="oidc-email"
                type="email"
                value={pending.email}
                readOnly
                disabled
                className="bg-fl-bg border-fl-border text-fl-muted-2 w-full cursor-not-allowed border px-4 py-3 font-mono text-sm opacity-75"
              />
            </div>

            <div>
              <label
                htmlFor="oidc-username"
                className="text-fl-muted-2 mb-2 block font-mono text-xs tracking-widest uppercase"
              >
                {tRegister('username')}
              </label>
              <input
                id="oidc-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                className="bg-fl-bg border-fl-border text-fl-fg focus:border-fl-border-2 w-full border px-4 py-3 font-mono text-sm transition-colors focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="oidc-display-name"
                className="text-fl-muted-2 mb-2 block font-mono text-xs tracking-widest uppercase"
              >
                {tRegister('displayName')}
              </label>
              <input
                id="oidc-display-name"
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder={tRegister('displayNamePlaceholder')}
                className="bg-fl-bg border-fl-border text-fl-fg placeholder:text-fl-muted-4 focus:border-fl-border-2 w-full border px-4 py-3 font-mono text-sm transition-colors focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="oidc-native-language"
                className="text-fl-muted-2 mb-2 block font-mono text-xs tracking-widest uppercase"
              >
                {tRegister('nativeLanguage')}
              </label>
              <select
                id="oidc-native-language"
                value={nativeLanguage}
                onChange={(e) =>
                  setNativeLanguage(e.target.value as LanguageCode)
                }
                className="bg-fl-bg border-fl-border text-fl-fg focus:border-fl-border-2 w-full appearance-none border px-4 py-3 font-mono text-sm transition-colors focus:outline-none"
              >
                {[...LANGUAGES]
                  .sort((a, b) => tLang(a).localeCompare(tLang(b)))
                  .map((code) => (
                    <option key={code} value={code}>
                      {tLang(code)}
                    </option>
                  ))}
              </select>
            </div>

            <div className="flex items-start gap-2.5 pt-1">
              <input
                id="oidc-terms"
                type="checkbox"
                checked={termsAccepted}
                onChange={(e) => setTermsAccepted(e.target.checked)}
                className="accent-fl-accent mt-0.5 h-4 w-4 flex-shrink-0 cursor-pointer"
              />
              <label
                htmlFor="oidc-terms"
                className="text-fl-hint text-fl-muted-2 font-mono leading-relaxed"
              >
                {tRegister('termsAccept')}{' '}
                <a
                  href={checkoutNavigationHref(
                    '/terms',
                    effectivePlan,
                    null,
                    'register-oidc'
                  )}
                  className="text-fl-muted-1 hover:text-fl-fg underline underline-offset-2 transition-colors"
                >
                  {tRegister('termsLink')}
                </a>{' '}
                {tRegister('andWord')}{' '}
                <a
                  href={checkoutNavigationHref(
                    '/privacy',
                    effectivePlan,
                    null,
                    'register-oidc'
                  )}
                  className="text-fl-muted-1 hover:text-fl-fg underline underline-offset-2 transition-colors"
                >
                  {tRegister('privacyLink')}
                </a>
              </label>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="bg-fl-accent text-fl-accent-fg hover:bg-fl-accent/90 mt-2 w-full py-3 font-mono text-sm font-bold tracking-widest uppercase transition-colors disabled:opacity-40"
            >
              {submitting ? (
                <>
                  <Loader2 className="mr-2 inline h-4 w-4 animate-spin" />
                  {tRegister('creatingAccount')}
                </>
              ) : (
                t('submit')
              )}
            </button>
          </form>

          <p className="text-fl-label text-fl-muted-2 mt-6 text-center font-mono tracking-wide">
            <Link
              href={checkoutNavigationHref('/login', effectivePlan)}
              className="text-fl-muted-1 hover:text-fl-fg transition-colors"
            >
              {t('cancelToLogin')}
            </Link>
          </p>
        </div>
      </div>
    </div>
  )
}

export default function OidcCompletePage() {
  return (
    <Suspense>
      <OidcCompleteForm />
    </Suspense>
  )
}
