import React from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { NextIntlClientProvider } from 'next-intl'
import { useConfigStore } from '@/store/config'
import en from '../../../messages/en.json'

const { search } = vi.hoisted(() => ({ search: { value: '' } }))

vi.mock('@/lib/api', () => ({ apiFetch: vi.fn() }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(search.value),
}))

import LoginPage from '@/app/(auth)/login/page'

function renderLogin() {
  return render(
    <NextIntlClientProvider locale="en" messages={en}>
      <LoginPage />
    </NextIntlClientProvider>
  )
}

beforeEach(() => {
  search.value = ''
  useConfigStore.setState(
    {
      ...useConfigStore.getInitialState(),
      loaded: true,
      oidcEnabled: true,
      oidcProviderName: 'Keycloak',
    },
    true
  )
})

afterEach(() => cleanup())

describe('OIDC login', () => {
  it('links to the backend OIDC flow alongside the password form', () => {
    const { container } = renderLogin()

    const link = screen.getByRole('link', { name: 'Continue with Keycloak' })
    expect(link.getAttribute('href')).toBe('/api/auth/oidc/login')
    expect(container.querySelector('form')?.hidden).toBe(false)
  })

  it('hides password sign-in when local authentication is disabled', () => {
    useConfigStore.setState({ localAuthEnabled: false })
    const { container } = renderLogin()

    expect(container.querySelector('form')?.hidden).toBe(true)
    expect(screen.queryByText(en.auth.login.forgotPassword)).toBeNull()
  })

  it.each([
    ['failed', en.auth.login.oidcFailed],
    ['registration_closed', en.auth.login.oidcRegistrationClosed],
  ])('shows the %s callback error', (code, message) => {
    search.value = `oidc_error=${code}`
    renderLogin()

    expect(screen.getByText(`✕ ${message}`)).toBeTruthy()
  })
})
