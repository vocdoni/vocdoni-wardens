import { readFileSync } from 'node:fs'

// Emits the page's index.html, which needs no template engine.
export default class HtmlPlugin {
  apply(compiler) {
    const { RawSource } = compiler.webpack.sources
    compiler.hooks.thisCompilation.tap('html', compilation => {
      compilation.hooks.processAssets.tap(
        { name: 'html', stage: compiler.webpack.Compilation.PROCESS_ASSETS_STAGE_ADDITIONAL },
        () => {
          const html = readFileSync(new URL('./index.html', import.meta.url), 'utf8')
          compilation.emitAsset('index.html', new RawSource(html.replace('type="module" ', '')))
        }
      )
    })
  }
}
