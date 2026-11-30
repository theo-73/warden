package monitor

import _ "embed"

//go:embed assets/index.html
var dashboardIndexHTML string

//go:embed assets/styles.css
var dashboardStylesCSS string

//go:embed assets/app.js
var dashboardAppJS string
