import { useState, type ReactNode } from 'react'
import { PreferencesContext, type Preferences } from '../../hooks/preferences-context'

const storageKey = 'forensix.ui.preferences'
const defaults: Preferences = { sidebar: 'automatic', density: 'comfortable', timezone: 'utc' }

function loadPreferences(): Preferences {
  try {
    const value: Partial<Preferences> | null = JSON.parse(localStorage.getItem(storageKey) ?? 'null')
    return {
      sidebar: value?.sidebar === 'expanded' || value?.sidebar === 'collapsed'
        ? value.sidebar : defaults.sidebar,
      density: value?.density === 'compact' ? value.density : defaults.density,
      timezone: value?.timezone === 'local' ? value.timezone : defaults.timezone,
    }
  } catch {
    return defaults
  }
}

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [preferences, setPreferences] = useState(loadPreferences)

  function savePreferences(next: Preferences) {
    setPreferences(next)
    try {
      localStorage.setItem(storageKey, JSON.stringify(next))
    } catch {
      // The current session still works when storage is blocked.
    }
  }

  function setPreference<K extends keyof Preferences>(key: K, value: Preferences[K]) {
    savePreferences({ ...preferences, [key]: value })
  }

  return <PreferencesContext.Provider value={{ preferences, setPreference, resetPreferences: () => savePreferences(defaults) }}>
    {children}
  </PreferencesContext.Provider>
}
