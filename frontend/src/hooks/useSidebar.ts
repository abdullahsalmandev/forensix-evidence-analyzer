import { useSyncExternalStore } from 'react'
import { usePreferences } from './preferences-context'

const query = '(max-width: 63.99rem)'

function subscribe(callback: () => void) {
  const media = window.matchMedia(query)
  media.addEventListener('change', callback)
  return () => media.removeEventListener('change', callback)
}

export function useSidebar() {
  const narrow = useSyncExternalStore(subscribe, () => window.matchMedia(query).matches, () => false)
  const { preferences, setPreference } = usePreferences()
  const collapsed = preferences.sidebar === 'collapsed' || (preferences.sidebar === 'automatic' && narrow)
  return {
    collapsed,
    toggle: () => setPreference('sidebar', collapsed ? 'expanded' : 'collapsed'),
  }
}
