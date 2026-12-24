package assets

import _ "embed"

//go:embed web/index.html
var IndexHTML string

//go:embed icons/icon.ico
var IconICO []byte

//go:embed wintun/wintun_amd64.dll
var WintunAMD64 []byte
