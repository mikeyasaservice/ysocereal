rule PHP_Object_Serialization_Detection {
    meta:
        description = "Detects PHP serialized objects"
        severity = "High"
        id = "PHPObj_5c911c7c-d699-4366-845b-f087b5ec1f87"
    strings:
        $pattern_0 = { 4f3a }
        $pattern_1 = { 613a }
        $pattern_2 = { 733a }
        $keyword_0 = "system"
        $keyword_1 = "exec"
        $keyword_2 = "passthru"
        $keyword_3 = "system"
        $encoded_hex_0 = { 34663361 }
        $encoded_hex_1 = { 36313361 }
        $encoded_hex_2 = { 37333361 }
        $encoded_base64_0 = { 547a6f3d }
        $encoded_base64_1 = { 59546f3d }
        $encoded_base64_2 = { 637a6f3d }
        $encoded_zlib_0 = { 789cf3b7020000da008a }
        $encoded_zlib_1 = { 789c4bb4020000fe009c }
        $encoded_zlib_2 = { 789c2bb60200012200ae }
        $encoded_rot13_0 = { 423a }
        $encoded_rot13_1 = { 6e3a }
        $encoded_rot13_2 = { 663a }
        $encoded_base64_offset_0 = { 504f67 }
        $encoded_base64_offset_1 = { 684f67 }
        $encoded_base64_offset_2 = { 7a4f67 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f2f4f33416743486d4454774167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f307530416743726b5450374167414141413d3d }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f79753241674234346365444167414141413d3d }
        $encoded_url_0 = { 4f253341 }
        $encoded_url_1 = { 61253341 }
        $encoded_url_2 = { 73253341 }
        $encoded_utf16le_0 = { 4f003a00 }
        $encoded_utf16le_1 = { 61003a00 }
        $encoded_utf16le_2 = { 73003a00 }
        $encoded_raw_0 = { 4f3a }
        $encoded_raw_1 = { 613a }
        $encoded_raw_2 = { 733a }
        $encoded_utf16be_0 = { 004f003a }
        $encoded_utf16be_1 = { 0061003a }
        $encoded_utf16be_2 = { 0073003a }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
