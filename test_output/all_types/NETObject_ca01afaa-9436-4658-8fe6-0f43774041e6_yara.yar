rule _NET_Object_Detection {
    meta:
        description = "Detects .NET BinaryFormatter serialization"
        severity = "High"
        id = "NETObject_ca01afaa-9436-4658-8fe6-0f43774041e6"
    strings:
        $pattern_0 = { 0001000000 }
        $pattern_1 = { 0001000000ffffffff }
        $keyword_0 = "System.Diagnostics.Process"
        $keyword_1 = "test"
        $encoded_hex_0 = { 30303031303030303030 }
        $encoded_hex_1 = { 303030313030303030306666666666666666 }
        $encoded_url_0 = { 253030253031253030253030253030 }
        $encoded_url_1 = { 253030253031253030253030253030254546254246254244254546254246254244254546254246254244254546254246254244 }
        $encoded_raw_0 = { 0001000000 }
        $encoded_raw_1 = { 0001000000ffffffff }
        $encoded_utf16be_0 = { 00000001000000000000 }
        $encoded_utf16be_1 = { 00000001000000000000fffdfffdfffdfffd }
        $encoded_zlib_0 = { 789c6360646060000000090002 }
        $encoded_zlib_1 = { 789c6360646060f80f04000a0703fe }
        $encoded_base64_offset_0 = { 41415141414141 }
        $encoded_base64_offset_1 = { 414151414141502f2f2f2f38 }
        $encoded_rot13_0 = { 0001000000 }
        $encoded_rot13_1 = { 0001000000ffffffff }
        $encoded_base64_0 = { 414145414141413d }
        $encoded_base64_1 = { 414145414141442f2f2f2f2f }
        $encoded_utf16le_0 = { 00000100000000000000 }
        $encoded_utf16le_1 = { 00000100000000000000fdfffdfffdfffdff }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f324e675a474267414142346b4a352b4251414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f324e675a4742672b413845414e4d304750514a41414141 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
