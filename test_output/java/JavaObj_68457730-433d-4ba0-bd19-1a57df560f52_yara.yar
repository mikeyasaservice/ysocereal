rule Java_Serialization_Detection {
    meta:
        description = "Detects Java serialized objects"
        severity = "High"
        id = "JavaObj_68457730-433d-4ba0-bd19-1a57df560f52"
    strings:
        $pattern_0 = { aced }
        $pattern_1 = { aced0005 }
        $keyword_0 = "java.lang.Runtime"
        $keyword_1 = "ProcessBuilder"
        $keyword_2 = "cmd.exe"
        $encoded_zlib_0 = { 789c5bf316000247019a }
        $encoded_zlib_1 = { 789c5bf3968115000580019f }
        $encoded_raw_0 = { aced }
        $encoded_raw_1 = { aced0005 }
        $encoded_base64_offset_0 = { 733751 }
        $encoded_base64_offset_1 = { 7337514146 }
        $encoded_url_0 = { 254546254246254244254546254246254244 }
        $encoded_url_1 = { 254546254246254244254546254246254244253030253035 }
        $encoded_base64_0 = { 724f303d }
        $encoded_base64_1 = { 724f304142513d3d }
        $encoded_hex_0 = { 61636564 }
        $encoded_hex_1 = { 6163656430303035 }
        $encoded_utf16be_0 = { fffdfffd }
        $encoded_utf16be_1 = { fffdfffd00000005 }
        $encoded_rot13_0 = { aced }
        $encoded_rot13_1 = { aced0005 }
        $encoded_utf16le_0 = { fdfffdff }
        $encoded_utf16le_1 = { fdfffdff00000500 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f31767a46674466663943644167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f31767a6c6f4556414e334f7166634541414141 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
