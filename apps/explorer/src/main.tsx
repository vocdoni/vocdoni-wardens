import { StrictMode } from 'react'
import ReactDOM from 'react-dom/client'
import { AppProviders } from '~app/AppProviders'

const root = document.getElementById('root')
if (!root) throw new Error('Root element not found')

const start = async () => {
  // Development only: answer hub requests from fixtures. The branch is dropped from normal builds.
  if (import.meta.env.VITE_API_MOCK) {
    const { installMockHubs } = await import('~mocks/install')
    installMockHubs()
  }
  if (import.meta.env.VITE_VERIFY_MOCK) {
    const { installMockVerifier } = await import('~mocks/install')
    installMockVerifier()
  }
  ReactDOM.createRoot(root).render(
    <StrictMode>
      <AppProviders />
    </StrictMode>
  )
}

void start()
