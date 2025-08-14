rule Apache_Struts_OGNL_Detection {
    meta:
        description = "Detects Apache Struts OGNL injection"
        severity = "High"
        id = "struts_15cc6db7-d031-4223-bb51-3694504bfd2c"
    strings:
        $pattern_0 = { 257b }
        $pattern_1 = { 406a6176612e6c616e672e52756e74696d6540 }
        $pattern_2 = { 235f6d656d626572416363657373 }
        $keyword_0 = "getRuntime"
        $keyword_1 = "exec"
        $keyword_2 = "test"
        $encoded_utf16be_0 = { 0025007b }
        $encoded_utf16be_1 = { 0040006a006100760061002e006c0061006e0067002e00520075006e00740069006d00650040 }
        $encoded_utf16be_2 = { 0023005f006d0065006d006200650072004100630063006500730073 }
        $encoded_raw_0 = { 257b }
        $encoded_raw_1 = { 406a6176612e6c616e672e52756e74696d6540 }
        $encoded_raw_2 = { 235f6d656d626572416363657373 }
        $encoded_base64_offset_0 = { 6c6577 }
        $encoded_base64_offset_1 = { 41616d4632595335735957356e4c6c4a31626e527062575641 }
        $encoded_base64_offset_2 = { 6a5832316c62574a6c636b466a5932567a6377 }
        $encoded_hex_0 = { 32353762 }
        $encoded_hex_1 = { 3430366136313736363132653663363136653637326535323735366537343639366436353430 }
        $encoded_hex_2 = { 32333566366436353664363236353732343136333633363537333733 }
        $encoded_utf16le_0 = { 25007b00 }
        $encoded_utf16le_1 = { 40006a006100760061002e006c0061006e0067002e00520075006e00740069006d0065004000 }
        $encoded_utf16le_2 = { 23005f006d0065006d00620065007200410063006300650073007300 }
        $encoded_url_0 = { 253235253742 }
        $encoded_url_1 = { 2534306a6176612e6c616e672e52756e74696d65253430 }
        $encoded_url_2 = { 2532335f6d656d626572416363657373 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f314f7442674373617631754167414141413d3d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f3350495369784c314d744a7a4576584379724e4b386e4d54585541414356345845515441414141 }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f314f4f7a30334e54556f74636b784f5469307542674469563033634467414141413d3d }
        $encoded_rot13_0 = { 257b }
        $encoded_rot13_1 = { 40776e696e2e796e61742e45686167767a7240 }
        $encoded_rot13_2 = { 235f7a727a6f72654e7070726666 }
        $encoded_zlib_0 = { 789c53ad060000c700a1 }
        $encoded_zlib_1 = { 789c73c84a2c4bd4cb49cc4bd70b2acd2bc9cc4d75000045410705 }
        $encoded_zlib_2 = { 789c538ecf4dcd4d4a2d724c4e4e2d2e060025c1054d }
        $encoded_base64_0 = { 4a58733d }
        $encoded_base64_1 = { 51477068646d4575624746755a793553645735306157316c51413d3d }
        $encoded_base64_2 = { 493139745a5731695a584a4259324e6c63334d3d }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
