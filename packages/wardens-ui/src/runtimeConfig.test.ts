import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

describe('docker/webapp/runtime-config.sh', () => {
  const run = (env: Record<string, string>) => {
    const root = mkdtempSync(path.join(tmpdir(), 'wx-entrypoint-'))
    execFileSync('sh', [path.resolve(__dirname, '../../../docker/webapp/runtime-config.sh')], {
      env: { PATH: process.env.PATH ?? '', NGINX_HTML_ROOT: root, NGINX_CSP_FILE: path.join(root, 'csp.conf'), ...env },
    })
    const script = readFileSync(path.join(root, 'runtime-config.js'), 'utf8')
    const target: { __RUNTIME_CONFIG__?: Record<string, string>; hacked?: boolean } = {}
    new Function('window', script)(target)
    return { script, config: target.__RUNTIME_CONFIG__, hacked: target.hacked, csp: readFileSync(path.join(root, 'csp.conf'), 'utf8') }
  }

  /** The nginx line's policy, one entry per directive; a directive twice fails. */
  const directives = (line: string) => {
    const m = /^add_header Content-Security-Policy "([^"]*)" always;\n$/.exec(line)
    expect(m, line).not.toBeNull()
    const parts = (m?.[1] ?? '').split(';').map((d) => d.trim().split(/\s+/))
    expect(new Set(parts.map(([name]) => name)).size).toBe(parts.length)
    return Object.fromEntries(parts.map(([name, ...values]) => [name, values]))
  }

  it('writes a content security policy that reaches the configured hubs and gate, and runs the wasm', () => {
    const p = directives(
      run({
        WEBAPP: 'votingapp',
        VOTINGAPP_HUB_URL: 'http://localhost:8700',
        VOTINGAPP_HUBS: 'Test hub=http://10.0.0.5:8700|http://localhost:8090/trusted/hub.txt',
        VOTINGAPP_GATE_URL: 'http://localhost:8095/',
        VOTINGAPP_EXPLORER_URL: 'http://localhost:8080',
      }).csp,
    )
    expect(p['default-src']).toEqual(["'self'"])
    expect(p['script-src']).toEqual(["'self'", "'wasm-unsafe-eval'"])
    expect(p['worker-src']).toEqual(["'self'", 'blob:'])
    expect(p['object-src']).toEqual(["'none'"])
    expect(p['base-uri']).toEqual(["'none'"])
    expect(p['frame-ancestors']).toEqual(["'self'"])
    // Any https hub a reader picks; plain http only as configured. The explorer is only linked.
    expect(p['connect-src']).toEqual(["'self'", 'https:', 'http://localhost:8700', 'http://10.0.0.5:8700', 'http://localhost:8090', 'http://localhost:8095'])
  })

  it('never lets a configured value add a directive or a source of its own', () => {
    const p = directives(
      run({ WEBAPP: 'explorer', EXPLORER_HUB_URL: "http://evil.test:1; script-src 'unsafe-inline' *", EXPLORER_HUBS: 'x=javascript:alert(1)|data:text/plain,1' }).csp,
    )
    expect(p['script-src']).toEqual(["'self'", "'wasm-unsafe-eval'"])
    expect(p['connect-src']).toEqual(["'self'", 'https:', 'http://evil.test:1'])
  })

  it('writes the hub settings as JSON', () => {
    const hubs = 'First hub=http://localhost:8700|http://localhost:8080/trusted/hub.txt,Second hub=http://localhost:8701'
    const { script, config } = run({
      WEBAPP: 'explorer',
      EXPLORER_HUB_URL: 'http://localhost:8700',
      EXPLORER_HUBS: hubs,
    })
    expect(config).toEqual({ HUB_URL: 'http://localhost:8700', HUBS: hubs })
    expect(script).toBe(`window.__RUNTIME_CONFIG__ = ${JSON.stringify({ HUB_URL: 'http://localhost:8700', HUBS: hubs })}\n`)
    expect(run({ WEBAPP: 'explorer' }).config).toEqual({ HUB_URL: '', HUBS: '' })
  })

  it('keeps hostile values as data', () => {
    const evil = `x"};window.hacked=true;//\\' </script><script>window.hacked=true</script>\n\`\${1}\``
    const { script, config, hacked } = run({ WEBAPP: 'explorer', EXPLORER_HUB_URL: evil, EXPLORER_HUBS: `"=${evil}` })
    expect(hacked).toBeUndefined()
    expect(config?.HUB_URL).toBe(evil.replace('\n', ''))
    expect(script).not.toContain('</script>')
    expect(script.trim().split('\n')).toHaveLength(1)
  })

  it("reads each app's own variables and keys", () => {
    const env = { EXPLORER_HUB_URL: 'http://explorer.test', VOTINGAPP_HUB_URL: 'http://votingapp.test' }
    expect(run({ WEBAPP: 'explorer', ...env }).config).toEqual({ HUB_URL: 'http://explorer.test', HUBS: '' })
    expect(
      run({ WEBAPP: 'votingapp', ...env, VOTINGAPP_EXPLORER_URL: 'http://e.test', VOTINGAPP_GATE_URL: 'http://g.test' })
        .config,
    ).toEqual({
      HUB_URL: 'http://votingapp.test',
      HUBS: '',
      EXPLORER_URL: 'http://e.test',
      GATE_URL: 'http://g.test',
    })
  })

  it('refuses an unknown app', () => {
    expect(() => run({ WEBAPP: 'other' })).toThrow()
  })
})
