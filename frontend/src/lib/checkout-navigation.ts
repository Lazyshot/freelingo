import type { BillingInterval } from '@/lib/billing-copy'

export function getSelectedPlan(plan: string | null): BillingInterval | null {
  return plan === 'monthly' || plan === 'yearly' ? plan : null
}

export function checkoutNavigationHref(
  path:
    | '/register'
    | '/register/oidc'
    | '/login'
    | '/onboarding'
    | '/settings'
    | '/terms'
    | '/privacy',
  plan: string | null,
  invite?: string | null,
  from: 'register' | 'register-oidc' = 'register'
): string {
  const query = new URLSearchParams()
  if (path === '/terms' || path === '/privacy') query.set('from', from)
  const selectedPlan = getSelectedPlan(plan)
  if (selectedPlan) query.set('plan', selectedPlan)
  if (
    invite &&
    path !== '/onboarding' &&
    path !== '/settings' &&
    path !== '/register/oidc'
  ) {
    query.set('invite', invite)
  }
  const search = query.toString()
  return `${path}${search ? `?${search}` : ''}${path === '/settings' ? '#plan' : ''}`
}

export function oidcLoginHref(
  plan: string | null,
  invite?: string | null
): string {
  const query = new URLSearchParams()
  const selectedPlan = getSelectedPlan(plan)
  if (selectedPlan) query.set('plan', selectedPlan)
  if (invite && invite.trim()) query.set('invite', invite.trim())
  const search = query.toString()
  return `/api/auth/oidc/login${search ? `?${search}` : ''}`
}
