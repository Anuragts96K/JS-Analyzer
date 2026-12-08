/* Third-party vendor bundle used by the demo.
 *
 * It intentionally contains no secrets. It is full of the exact patterns
 * that used to fool naive scanners: Babel class descriptors (key:"push"),
 * CSS class names, font names, localization keys and XML namespace URLs.
 * A correct scanner reports none of these as key material.
 */
var _createClass = (function () {
  function defineProperties(target, props) {
    for (var i = 0; i < props.length; i++) {
      var descriptor = props[i];
      descriptor.enumerable = descriptor.enumerable || false;
      descriptor.configurable = true;
      if ("value" in descriptor) descriptor.writable = true;
      Object.defineProperty(target, descriptor.key, descriptor);
    }
  }
  return function (Constructor, protoProps, staticProps) {
    if (protoProps) defineProperties(Constructor.prototype, protoProps);
    if (staticProps) defineProperties(Constructor, staticProps);
    return Constructor;
  };
})();

var Widget = (function () {
  function Widget() {
    this.key = "slides";
    this.active = "active";
    this.defaultPivotStyle = "PivotStyleMedium4";
  }

  _createClass(Widget, [
    { key: "push", value: function push(item) { return item; } },
    { key: "unshift", value: function unshift(item) { return item; } },
    { key: "shift", value: function shift() { return null; } },
    { key: "clear", value: function clear() { return this; } },
    { key: "join", value: function join(sep) { return sep; } },
    { key: "concat", value: function concat(other) { return other; } },
    { key: "consume", value: function consume() { return null; } },
    { key: "first", value: function first() { return null; } },
    { key: "toString", value: function toString() { return "widget"; } },
    { key: "characterToGlyph", value: function characterToGlyph(ch) { return ch; } },
    { key: "advancesForGlyphs", value: function advancesForGlyphs() { return []; } },
    { key: "embedPatternColorSpaces", value: function embedPatternColorSpaces() {} },
    { key: "getPatternColorSpaceId", value: function getPatternColorSpaceId() {} },
    { key: "continueOnNewPage", value: function continueOnNewPage() {} },
    { key: "ligatureCaretPositions", value: function ligatureCaretPositions() {} },
    { key: "hideData", value: function hideData() {} },
    { key: "_setupEncryption", value: function _setupEncryption() { return false; } },
    { key: "_setupEncryptionV5", value: function _setupEncryptionV5() { return false; } }
  ]);

  return Widget;
})();

var uiConfig = {
  active: "active",
  current: "current",
  slideActiveClass: "swiper-slide-active",
  bulletActiveClass: "swiper-bullet-active",
  defaultPivotStyle: "PivotStyleMedium4",
  textKey: "printChart",
  titleKey: "downloadPNG",
  textKeyFullscreen: "viewFullscreen",
  fontName: "Psalter_Pahlavi",
  secondaryFont: "Meroitic_Cursive",
  iconFont: "bootstrap-icons",
  monkey: "banana",
  keyboard: "boolean",
  archive: "/tmp/archive",
  namespaceSvg: "http://www.w3.org/2000/svg",
  namespaceXlink: "http://www.w3.org/1999/xlink",
  fontUrl: "https://fonts.gstatic.com/s/notosans/v42/demo-font.woff2",
  licenseUrl: "https://github.com/twbs/bootstrap/blob/main/LICENSE",
  docsUrl: "https://getbootstrap.com/docs/5.3/getting-started/introduction/"
};

var HighchartsLikeDefaults = {
  chart: { styledMode: true },
  exporting: {
    buttons: {
      contextButton: {
        menuItems: ["viewFullscreen", "printChart", "downloadPNG", "downloadJPEG", "downloadPDF", "downloadSVG"]
      }
    }
  }
};

function createMenuButton(label) {
  var button = document.createElement("button");
  button.className = "dt-button-active";
  button.setAttribute("aria-label", label);
  button.textContent = label;
  return button;
}

window.demoVendor = {
  Widget: Widget,
  uiConfig: uiConfig,
  defaults: HighchartsLikeDefaults,
  createMenuButton: createMenuButton
};
