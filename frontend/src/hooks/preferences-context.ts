import { createContext, useContext } from 'react'

export type Preferences = {
  sidebar: 'expanded' | 'collapsed' | 'automatic'
  density: 'comfortable' | 'compact'
  timezone: 'utc' | 'local'
}

export const PreferencesContext = createContext<{
  preferences: Preferences
  resetPreferences: () => void
  setPreference: <K extends keyof Preferences>(key: K, value: Preferences[K]) => void
} | null>(null)

export function usePreferences() {
  const context = useContext(PreferencesContext)
  if (!context) throw new Error('Preferences provider is missing')
  return context
}
