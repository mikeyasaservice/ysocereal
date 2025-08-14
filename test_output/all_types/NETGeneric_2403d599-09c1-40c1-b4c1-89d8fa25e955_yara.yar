rule _NET_Generic_Type_Detection {
    meta:
        description = "Detects .NET generic type serialization"
        severity = "High"
        id = "NETGeneric_2403d599-09c1-40c1-b4c1-89d8fa25e955"
    strings:
        $pattern_0 = { 74797065 }
        $pattern_1 = { 53797374656d2e }
        $keyword_0 = "System.Diagnostics.Process"
        $keyword_1 = "test"
        $encoded_url_0 = { 74797065 }
        $encoded_url_1 = { 53797374656d2e }
        $encoded_base64_offset_0 = { 306558426c }
        $encoded_base64_offset_1 = { 5465584e305a573075 }
        $encoded_base64_0 = { 64486c775a513d3d }
        $encoded_base64_1 = { 55336c7a644756744c673d3d }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f7975704c45674641436c58336f774541414141 }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f7775754c43354a7a6455444147664d7972734841414141 }
        $encoded_utf16le_0 = { 7400790070006500 }
        $encoded_utf16le_1 = { 530079007300740065006d002e00 }
        $encoded_raw_0 = { 74797065 }
        $encoded_raw_1 = { 53797374656d2e }
        $encoded_hex_0 = { 3734373937303635 }
        $encoded_hex_1 = { 3533373937333734363536643265 }
        $encoded_zlib_0 = { 789c2ba92c480500048401c3 }
        $encoded_zlib_1 = { 789c0bae2c2e49cdd503000b6802b4 }
        $encoded_rot13_0 = { 676c6372 }
        $encoded_rot13_1 = { 466c6667727a2e }
        $encoded_utf16be_0 = { 0074007900700065 }
        $encoded_utf16be_1 = { 00530079007300740065006d002e }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
