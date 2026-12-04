import React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import { useAuthStore } from '@/store/auth'
import { useConfigStore } from '@/store/config'

const { searchParams, push } = vi.hoisted(() => ({
  searchParams: new URLSearchParams(),
  push: vi.fn(),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push }),
  useSearchParams: () => searchParams,
}))

vi.mock('next-intl', () => ({
  useTranslations:
    (namespace: string) => (key: string, values?: Record<string, string>) =>
      values ? `${namespace}.${key}:${JSON.stringify(values)}` : `${namespace}.${key}`,
  useLocale: () => 'en',
}))

vi.mock('next/link', () => ({
  default: ({
    href,
    children,
    ...props
  }: React.AnchorHTMLAttributes<HTMLAnchorElement>) =>
    React.createElement('a', { href, ...props }, children),
}))

import LoginPage from '@/app/(auth)/login/page'
import RegisterPage from '@/app/(auth)/register/page'
import OidcCompletePage from '@/app/(auth)/register/oidc/page'
import { ProfileSection } from '@/components/settings/ProfileSection'

beforeEach(() => {
  for (const key of Array.from(searchParams.keys())) searchParams.delete(key)
  push.mockReset()
  useAuthStore.setState({ ...useAuthStore.getInitialState() }, true)
  useConfigStore.setState({ ...useConfigStore.getInitialState() }, true)
  vi.stubGlobal('fetch', vi.fn())
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('OIDC frontend authentication flows', () => {
  it('shows only OIDC button on /login when local auth is disabled and maps oidc_error', async () => {
    searchParams.set('oidc_error', 'email_unverified')
    searchParams.set('plan', 'monthly')
    useConfigStore.setState({
      loaded: true,
      localAuthEnabled: false,
      oidcEnabled: true,
      oidcProviderName: 'Authentik',
    })

    const { container } = render(<LoginPage />)
    expect(container.querySelector('form')).toBeNull()
    expect(
      screen.getByText('✕ auth.login.oidcErrorEmailUnverified')
    ).toBeInTheDocument()
    const ssoLink = screen.getByRole('link', {
      name: 'auth.login.oidcContinue:{"provider":"Authentik"}',
    })
    expect(ssoLink).toHaveAttribute(
      'href',
      '/api/auth/oidc/login?plan=monthly'
    )
  })

  it('shows OIDC-only card on /register with invite when local auth is disabled', () => {
    searchParams.set('invite', 'inv-42')
    searchParams.set('plan', 'yearly')
    useConfigStore.setState({
      loaded: true,
      allowRegistration: false,
      localAuthEnabled: false,
      oidcEnabled: true,
      oidcProviderName: 'Keycloak',
    })

    const { container } = render(<RegisterPage />)
    expect(container.querySelector('form')).toBeNull()
    const ssoLink = screen.getByRole('link', {
      name: 'auth.register.oidcContinue:{"provider":"Keycloak"}',
    })
    expect(ssoLink).toHaveAttribute(
      'href',
      '/api/auth/oidc/login?plan=yearly&invite=inv-42'
    )
  })

  it('completes OIDC registration and starts a session before routing to onboarding', async () => {
    vi.mocked(fetch)
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            email: 'alice@example.com',
            suggested_username: 'alice',
            suggested_display_name: 'Alice',
            provider_name: 'Authentik',
            has_invite: false,
            plan: 'monthly',
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 7,
            username: 'alice',
            role: 'user',
            access_token: 'oidc-access-token',
          }),
          { status: 200 }
        )
      )

    const { container } = render(<OidcCompletePage />)
    await waitFor(() =>
      expect(
        screen.getByLabelText('auth.register.email')
      ).toHaveValue('alice@example.com')
    )
    expect(screen.getByLabelText('auth.register.email')).toBeDisabled()
    expect(screen.getByLabelText('auth.register.username')).toHaveValue('alice')
    expect(screen.getByLabelText('auth.register.displayName')).toHaveValue(
      'Alice'
    )
    expect(screen.getByLabelText('auth.register.nativeLanguage')).toBeDefined()

    fireEvent.click(screen.getByRole('checkbox'))
    await act(async () => {
      fireEvent.submit(container.querySelector('form')!)
    })

    expect(useAuthStore.getState().accessToken).toBe('oidc-access-token')
    expect(push).toHaveBeenCalledWith('/onboarding?plan=monthly')
  })

  it('hides password inputs and displays read-only SSO status in ProfileSection for OIDC-only users', () => {
    useConfigStore.setState({
      loaded: true,
      localAuthEnabled: true,
      oidcEnabled: true,
      oidcProviderName: 'Authentik',
    })
    useAuthStore.setState({
      accessToken: 'token',
      user: {
        id: 1,
        username: 'alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        role: 'user',
        native_language: 'en',
        has_password: false,
        oidc_linked: true,
        conversation_max_duration: 1800,
        conversation_inactivity_timeout: 180,
      },
    })

    render(<ProfileSection />)
    expect(screen.getByText('settings.oidcLinkedLabel')).toBeInTheDocument()
    expect(
      screen.getByText('settings.oidcLinkedProvider:{"provider":"Authentik"}')
    ).toBeInTheDocument()
    expect(screen.queryByText('settings.newPassword')).not.toBeInTheDocument()
  })

  it('starts authenticated OIDC linking from ProfileSection when unlinked', async () => {
    const assignMock = vi.fn()
    vi.stubGlobal('location', {
      ...window.location,
      assign: assignMock,
      search: '',
      pathname: '/settings',
      hash: '#account',
    })
    vi.mocked(fetch).mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          authorization_url: 'https://idp.example.com/authorize?state=abc',
        }),
        { status: 200 }
      )
    )
    useConfigStore.setState({
      loaded: true,
      localAuthEnabled: true,
      oidcEnabled: true,
      oidcProviderName: 'Authentik',
    })
    useAuthStore.setState({
      accessToken: 'token',
      user: {
        id: 1,
        username: 'alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        role: 'user',
        native_language: 'en',
        has_password: true,
        oidc_linked: false,
        conversation_max_duration: 1800,
        conversation_inactivity_timeout: 180,
      },
    })

    render(<ProfileSection />)
    const linkBtn = screen.getByRole('button', {
      name: 'settings.oidcLinkAction:{"provider":"Authentik"}',
    })
    fireEvent.click(linkBtn)

    await waitFor(() =>
      expect(assignMock).toHaveBeenCalledWith(
        'https://idp.example.com/authorize?state=abc'
      )
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/auth/oidc/link',
      expect.objectContaining({ method: 'POST', credentials: 'include' })
    )
  })

  it('shows localized OIDC link banner from URL query and strips oidc_link param', async () => {
    const replaceStateSpy = vi
      .spyOn(window.history, 'replaceState')
      .mockImplementation(() => {})
    vi.stubGlobal('location', {
      ...window.location,
      search: '?oidc_link=conflict',
      pathname: '/settings',
      hash: '#account',
    })
    useConfigStore.setState({
      loaded: true,
      localAuthEnabled: true,
      oidcEnabled: true,
      oidcProviderName: 'Authentik',
    })
    useAuthStore.setState({
      accessToken: 'token',
      user: {
        id: 1,
        username: 'alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        role: 'user',
        native_language: 'en',
        has_password: true,
        oidc_linked: false,
        conversation_max_duration: 1800,
        conversation_inactivity_timeout: 180,
      },
    })

    render(<ProfileSection />)
    await waitFor(() =>
      expect(
        screen.getByText('✕ settings.oidcLinkErrorConflict')
      ).toBeInTheDocument()
    )
    expect(replaceStateSpy).toHaveBeenCalledWith(null, '', '/settings#account')
    replaceStateSpy.mockRestore()
  })
})
