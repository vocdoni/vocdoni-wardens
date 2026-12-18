import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

describe('docker/webapp/runtime-config.sh', () => {
  const run = (env: Record<string, string>) => {
    const root = mkdtempSync(path.join(tmpdir(), 'wx-entrypoint-'))
    execFileSync('sh', [path.resolve(__dirname, '../../../docker/webapp/runtime-config.sh')], {
      env: { PATH: process.env.PATH ?? '', NGINX_HTML_ROOT: root, ...env },
    })
    const script = readFileSync(path.join(root, 'runtime-config.js'), 'utf8')
    const target: { __RUNTIME_CONFIG__?: Record<string, string>; hacked?: boolean } = {}
    new Function('window', script)(target)
    return { script, config: target.__RUNTIME_CONFIG__, hacked: target.hacked }
  }

  it('writes the hub settings as JSON', () => {
    const hubs = 'Stock hub=http://localhost:8700|http://localhost:8080/trusted-stock.txt,Verified hub=http://localhost:8701'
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
