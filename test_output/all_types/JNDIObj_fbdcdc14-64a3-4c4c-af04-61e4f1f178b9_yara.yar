rule JNDI_Injection_Detection {
    meta:
        description = "Detects JNDI injection patterns"
        severity = "High"
        id = "JNDIObj_fbdcdc14-64a3-4c4c-af04-61e4f1f178b9"
    strings:
        $pattern_0 = { 247b6a6e64693a }
        $pattern_1 = { 6c6461703a2f2f }
        $pattern_2 = { 726d693a2f2f }
        $keyword_0 = "javax.naming"
        $keyword_1 = "InitialContext"
        $keyword_2 = "test"
        $encoded_hex_0 = { 3234376236613665363436393361 }
        $encoded_hex_1 = { 3663363436313730336132663266 }
        $encoded_hex_2 = { 373236643639336132663266 }
        $encoded_rot13_0 = { 247b776171763a }
        $encoded_rot13_1 = { 79716e633a2f2f }
        $encoded_rot13_2 = { 657a763a2f2f }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f314f707a73704c7962514341492b363766494841414141 }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f38744a5353797730746348414c41765178304841414141 }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f79764b7a62545331776341626d4f56514159414141413d }
        $encoded_base64_offset_0 = { 6b653270755a476b36 }
        $encoded_base64_offset_1 = { 735a4746774f693876 }
        $encoded_base64_offset_2 = { 7962576b364c7938 }
        $encoded_base64_0 = { 4a487471626d52704f673d3d }
        $encoded_base64_1 = { 6247526863446f764c773d3d }
        $encoded_base64_2 = { 636d31704f693876 }
        $encoded_url_0 = { 2532342537426a6e6469253341 }
        $encoded_url_1 = { 6c646170253341253246253246 }
        $encoded_url_2 = { 726d69253341253246253246 }
        $encoded_raw_0 = { 247b6a6e64693a }
        $encoded_raw_1 = { 6c6461703a2f2f }
        $encoded_raw_2 = { 726d693a2f2f }
        $encoded_utf16le_0 = { 24007b006a006e00640069003a00 }
        $encoded_utf16le_1 = { 6c006400610070003a002f002f00 }
        $encoded_utf16le_2 = { 72006d0069003a002f002f00 }
        $encoded_utf16be_0 = { 0024007b006a006e00640069003a }
        $encoded_utf16be_1 = { 006c006400610070003a002f002f }
        $encoded_utf16be_2 = { 0072006d0069003a002f002f }
        $encoded_zlib_0 = { 789c53a9ceca4bc9b4020009e7027f }
        $encoded_zlib_1 = { 789ccb49492cb0d2d707000a33023a }
        $encoded_zlib_2 = { 789c2bcacdb4d2d7070007b201e1 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
