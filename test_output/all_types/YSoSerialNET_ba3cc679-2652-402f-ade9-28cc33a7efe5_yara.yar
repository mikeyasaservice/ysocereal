rule YSoSerial_NET_Detection {
    meta:
        description = "Detects YSoSerial.NET payloads (UTF-16LE)"
        severity = "High"
        id = "YSoSerialNET_ba3cc679-2652-402f-ade9-28cc33a7efe5"
    strings:
        $pattern_0 = { fffe }
        $pattern_1 = { ff01fffe }
        $keyword_0 = "ActivitySurrogateSelector"
        $keyword_1 = "TypeConfuseDelegate"
        $keyword_2 = "test"
        $encoded_base64_0 = { 2f2f343d }
        $encoded_base64_1 = { 2f77482f2f673d3d }
        $encoded_rot13_0 = { fffe }
        $encoded_rot13_1 = { ff01fffe }
        $encoded_hex_0 = { 66666665 }
        $encoded_hex_1 = { 6666303166666665 }
        $encoded_url_0 = { 254546254246254244254546254246254244 }
        $encoded_url_1 = { 254546254246254244253031254546254246254244254546254246254244 }
        $encoded_base64_offset_0 = { 2f2f67 }
        $encoded_base64_offset_1 = { 2f41662f2b }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f2f762f447743574d5069494167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f2f76502b503866414c4f526f6a634541414141 }
        $encoded_utf16be_0 = { fffdfffd }
        $encoded_utf16be_1 = { fffd0001fffdfffd }
        $encoded_raw_0 = { fffe }
        $encoded_raw_1 = { ff01fffe }
        $encoded_utf16le_0 = { fdfffdff }
        $encoded_utf16le_1 = { fdff0100fdfffdff }
        $encoded_zlib_0 = { 789cfbff0f0002fe01fe }
        $encoded_zlib_1 = { 789cfbcff8ff1f0006ff02fe }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
