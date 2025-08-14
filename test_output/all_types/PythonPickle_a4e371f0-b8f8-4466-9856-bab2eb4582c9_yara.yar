rule Python_Pickle_Serialization_Detection {
    meta:
        description = "Detects Python pickle serialized objects"
        severity = "High"
        id = "PythonPickle_a4e371f0-b8f8-4466-9856-bab2eb4582c9"
    strings:
        $pattern_0 = { 800495 }
        $pattern_1 = { 8003 }
        $pattern_2 = { 8002 }
        $pattern_3 = { 636f730a73797374656d0a }
        $keyword_0 = "os.system"
        $keyword_1 = "subprocess"
        $keyword_2 = "eval"
        $keyword_3 = "test"
        $encoded_utf16le_0 = { fdff0400fdff }
        $encoded_utf16le_1 = { fdff0300 }
        $encoded_utf16le_2 = { fdff0200 }
        $encoded_utf16le_3 = { 63006f0073000a00730079007300740065006d000a00 }
        $encoded_base64_offset_0 = { 41424a55 }
        $encoded_base64_offset_1 = { 414177 }
        $encoded_base64_offset_2 = { 414167 }
        $encoded_base64_offset_3 = { 6a62334d4b63336c7a644756744367 }
        $encoded_hex_0 = { 383030343935 }
        $encoded_hex_1 = { 38303033 }
        $encoded_hex_2 = { 38303032 }
        $encoded_hex_3 = { 36333666373330613733373937333734363536643061 }
        $encoded_raw_0 = { 800495 }
        $encoded_raw_1 = { 8003 }
        $encoded_raw_2 = { 8002 }
        $encoded_raw_3 = { 636f730a73797374656d0a }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f3274676d516f41585742392b674d414141413d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f3274674267414f3231506a4167414141413d3d }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f32746741674359363153554167414141413d3d }
        $encoded_gzip_base64_3 = { 4834734941414141414141412f30764f4c2b5971726977755363336c4167436b4d3673504377414141413d3d }
        $encoded_base64_0 = { 67415356 }
        $encoded_base64_1 = { 67414d3d }
        $encoded_base64_2 = { 6741493d }
        $encoded_base64_3 = { 5932397a436e4e356333526c62516f3d }
        $encoded_utf16be_0 = { fffd0004fffd }
        $encoded_utf16be_1 = { fffd0003 }
        $encoded_utf16be_2 = { fffd0002 }
        $encoded_utf16be_3 = { 0063006f0073000a00730079007300740065006d000a }
        $encoded_rot13_0 = { 800495 }
        $encoded_rot13_1 = { 8003 }
        $encoded_rot13_2 = { 8002 }
        $encoded_rot13_3 = { 7062660a666c6667727a0a }
        $encoded_zlib_0 = { 789c6b60990a000220011a }
        $encoded_zlib_1 = { 789c6b60060001050084 }
        $encoded_zlib_2 = { 789c6b60020001040083 }
        $encoded_zlib_3 = { 789c4bce2fe62aae2c2e49cde50200191a03ff }
        $encoded_url_0 = { 254546254246254244253034254546254246254244 }
        $encoded_url_1 = { 254546254246254244253033 }
        $encoded_url_2 = { 254546254246254244253032 }
        $encoded_url_3 = { 636f7325304173797374656d253041 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
