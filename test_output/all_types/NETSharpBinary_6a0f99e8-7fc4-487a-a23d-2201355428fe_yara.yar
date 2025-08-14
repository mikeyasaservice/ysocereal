rule _NET_SharpBinary_Detection {
    meta:
        description = "Detects .NET SharpBinary serialization"
        severity = "High"
        id = "NETSharpBinary_6a0f99e8-7fc4-487a-a23d-2201355428fe"
    strings:
        $pattern_0 = { 010601 }
        $keyword_0 = "System.Runtime.Serialization"
        $keyword_1 = "test"
        $encoded_base64_0 = { 41515942 }
        $encoded_rot13_0 = { 010601 }
        $encoded_raw_0 = { 010601 }
        $encoded_hex_0 = { 303130363031 }
        $encoded_base64_offset_0 = { 42426745 }
        $encoded_utf16be_0 = { 000100060001 }
        $encoded_zlib_0 = { 789c636463040000130009 }
        $encoded_url_0 = { 253031253036253031 }
        $encoded_utf16le_0 = { 010006000100 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f324e6b597751414e53546533774d414141413d }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
