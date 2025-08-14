rule _NET_ViewState_Detection {
    meta:
        description = "Detects .NET ViewState/LosFormatter serialization"
        severity = "High"
        id = "NETViewState_e7f754de-b6e1-4b33-9289-2a1a34099583"
    strings:
        $pattern_0 = { ff01 }
        $pattern_1 = { ff0101 }
        $keyword_0 = "System.Runtime"
        $keyword_1 = "ObjectStateFormatter"
        $keyword_2 = "test"
        $encoded_hex_0 = { 66663031 }
        $encoded_hex_1 = { 666630313031 }
        $encoded_utf16le_0 = { fdff0100 }
        $encoded_utf16le_1 = { fdff01000100 }
        $encoded_utf16be_0 = { fffd0001 }
        $encoded_utf16be_1 = { fffd00010001 }
        $encoded_url_0 = { 254546254246254244253031 }
        $encoded_url_1 = { 254546254246254244253031253031 }
        $encoded_base64_0 = { 2f77453d }
        $encoded_base64_1 = { 2f774542 }
        $encoded_zlib_0 = { 789cfbcf080002010101 }
        $encoded_zlib_1 = { 789cfbcfc8080003030102 }
        $encoded_rot13_0 = { ff01 }
        $encoded_rot13_1 = { ff0101 }
        $encoded_base64_offset_0 = { 2f4151 }
        $encoded_base64_offset_1 = { 2f415145 }
        $encoded_raw_0 = { ff01 }
        $encoded_raw_1 = { ff0101 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f2f765043414162332f716c4167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f2f7650794167414b4f7a464c774d414141413d }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
