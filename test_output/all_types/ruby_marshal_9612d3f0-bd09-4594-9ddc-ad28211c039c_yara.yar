rule Ruby_Marshal_Detection {
    meta:
        description = "Detects Ruby Marshal serialization"
        severity = "High"
        id = "ruby_marshal_9612d3f0-bd09-4594-9ddc-ad28211c039c"
    strings:
        $pattern_0 = { 0408 }
        $pattern_1 = { 04086f3a }
        $keyword_0 = "eval"
        $keyword_1 = "system"
        $keyword_2 = "test"
        $encoded_zlib_0 = { 789c63e100000012000d }
        $encoded_zlib_1 = { 789c63e1c8b70200014400b6 }
        $encoded_raw_0 = { 0408 }
        $encoded_raw_1 = { 04086f3a }
        $encoded_hex_0 = { 30343038 }
        $encoded_hex_1 = { 3034303836663361 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f3250684141444a583234724167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f325068794c634341436d335849514541414141 }
        $encoded_rot13_0 = { 0408 }
        $encoded_rot13_1 = { 0408623a }
        $encoded_base64_0 = { 4241673d }
        $encoded_base64_1 = { 424168764f673d3d }
        $encoded_base64_offset_0 = { 454341 }
        $encoded_base64_offset_1 = { 4543473836 }
        $encoded_url_0 = { 253034253038 }
        $encoded_url_1 = { 2530342530386f253341 }
        $encoded_utf16le_0 = { 04000800 }
        $encoded_utf16le_1 = { 040008006f003a00 }
        $encoded_utf16be_0 = { 00040008 }
        $encoded_utf16be_1 = { 00040008006f003a }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
