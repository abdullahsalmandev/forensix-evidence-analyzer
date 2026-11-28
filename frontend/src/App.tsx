import { Link, Route, Routes } from 'react-router-dom'
import { AppLayout } from './layouts/AppLayout'
import { HomePage } from './pages/HomePage'

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<HomePage />} />
        <Route path="*" element={
          <div>
            <h1 className="text-2xl font-semibold">Page unavailable</h1>
            <Link to="/" className="mt-4 inline-block text-accent underline">Return to system status</Link>
          </div>
        } />
      </Route>
    </Routes>
  )
}
