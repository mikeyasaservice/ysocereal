rule _NET_JavaScript_Serializer_Detection {
    meta:
        description = "Detects .NET JavaScriptSerializer patterns"
        severity = "High"
        id = "NETJavaScript_65c15090-1cf5-4510-8dc2-e2a409e478e9"
    strings:
        $pattern_0 = { 5f74797065 }
        $pattern_1 = { 5f5f74797065 }
        $keyword_0 = "System.Web.Script"
        $keyword_1 = "test"
        $encoded_rot13_0 = { 5f676c6372 }
        $encoded_rot13_1 = { 5f5f676c6372 }
        $encoded_raw_0 = { 5f74797065 }
        $encoded_raw_1 = { 5f5f74797065 }
        $encoded_url_0 = { 5f74797065 }
        $encoded_url_1 = { 5f5f74797065 }
        $encoded_utf16be_0 = { 005f0074007900700065 }
        $encoded_utf16be_1 = { 005f005f0074007900700065 }
        $encoded_hex_0 = { 35663734373937303635 }
        $encoded_hex_1 = { 356635663734373937303635 }
        $encoded_utf16le_0 = { 5f007400790070006500 }
        $encoded_utf16le_1 = { 5f005f007400790070006500 }
        $encoded_base64_offset_0 = { 6664486c775a51 }
        $encoded_base64_offset_1 = { 6658335235634755 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f34737671537849425141794a2f76524251414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f3475504c366b735341554172737644577759414141413d }
        $encoded_base64_0 = { 583352356347553d }
        $encoded_base64_1 = { 583139306558426c }
        $encoded_zlib_0 = { 789c8b2fa92c48050006600222 }
        $encoded_zlib_1 = { 789c8b8f2fa92c480500089b0281 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
