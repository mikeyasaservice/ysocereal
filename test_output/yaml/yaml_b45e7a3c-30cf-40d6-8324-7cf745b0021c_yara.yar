rule YAML_Deserialization_Detection {
    meta:
        description = "Detects YAML deserialization attacks (PyYAML, SnakeYAML, Ruby)"
        severity = "High"
        id = "yaml_b45e7a3c-30cf-40d6-8324-7cf745b0021c"
    strings:
        $pattern_0 = { 2121707974686f6e2f }
        $pattern_1 = { 21216a617661782e736372697074 }
        $pattern_2 = { 21727562792f }
        $keyword_0 = "os.system"
        $keyword_1 = "eval"
        $keyword_2 = "os.system"
        $encoded_hex_0 = { 323132313730373937343638366636653266 }
        $encoded_hex_1 = { 32313231366136313736363137383265373336333732363937303734 }
        $encoded_hex_2 = { 323137323735363237393266 }
        $encoded_utf16le_0 = { 2100210070007900740068006f006e002f00 }
        $encoded_utf16le_1 = { 210021006a0061007600610078002e00730063007200690070007400 }
        $encoded_utf16le_2 = { 210072007500620079002f00 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f314e554c4b677379636a50307763414b674c2b5a776b414141413d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f314e557a456f7353367a514b3034757969776f4151444e4d5478424467414141413d3d }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f314d734b6b3271314163416d58532b764159414141413d }
        $encoded_raw_0 = { 2121707974686f6e2f }
        $encoded_raw_1 = { 21216a617661782e736372697074 }
        $encoded_raw_2 = { 21727562792f }
        $encoded_base64_offset_0 = { 684958423564476876626938 }
        $encoded_base64_offset_1 = { 6849577068646d46344c6e4e6a636d6c776441 }
        $encoded_base64_offset_2 = { 68636e5669655338 }
        $encoded_base64_0 = { 495346776558526f62323476 }
        $encoded_base64_1 = { 4953467159585a686543357a59334a706348513d }
        $encoded_base64_2 = { 49584a31596e6b76 }
        $encoded_url_0 = { 253231253231707974686f6e253246 }
        $encoded_url_1 = { 2532312532316a617661782e736372697074 }
        $encoded_url_2 = { 25323172756279253246 }
        $encoded_zlib_0 = { 789c53542ca82cc9c8cfd307000e5c0314 }
        $encoded_zlib_1 = { 789c5354cc4a2c4bacd02b4e2eca2c28010022ab0520 }
        $encoded_zlib_2 = { 789c532c2a4daad4070007210213 }
        $encoded_utf16be_0 = { 002100210070007900740068006f006e002f }
        $encoded_utf16be_1 = { 00210021006a0061007600610078002e007300630072006900700074 }
        $encoded_utf16be_2 = { 00210072007500620079002f }
        $encoded_rot13_0 = { 2121636c677562612f }
        $encoded_rot13_1 = { 2121776e696e6b2e667065766367 }
        $encoded_rot13_2 = { 2165686f6c2f }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
