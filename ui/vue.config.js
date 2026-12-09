const path = require("path");
const { defineConfig } = require("@vue/cli-service");

module.exports = defineConfig({
  publicPath: "./",
  productionSourceMap: false,
  configureWebpack: {
    optimization: {
      splitChunks: {
        minSize: 10000,
        maxSize: 250000,
      },
    },
    performance: {
      hints: false,
    },
    ignoreWarnings: [
      /export 'default' \(imported as 'style\d+'\) was not found/,
    ],
    resolve: {
      alias: {
        crypto: path.resolve(__dirname, "src/shims/crypto.js"),
      },
    },
  },
  css: {
    loaderOptions: {
      sass: {
        sassOptions: {
          quietDeps: true,
        },
      },
    },
  },
  chainWebpack: (config) => {
    config.module
      .rule("images")
      .set("type", "asset/resource")
      .set("generator", {
        filename: "img/[name].[hash:8][ext]",
      });
  },
});
