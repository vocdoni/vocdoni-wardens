import HtmlPlugin from './html-plugin.js'

export default {
  mode: 'production',
  entry: './page.js',
  target: 'web',
  output: { filename: 'page.js', path: new URL('./dist', import.meta.url).pathname, clean: true, publicPath: '' },
  plugins: [new HtmlPlugin()],
  performance: { hints: false },
}
