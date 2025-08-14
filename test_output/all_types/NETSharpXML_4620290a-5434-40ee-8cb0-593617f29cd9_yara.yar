rule _NET_XML_Serializer_Detection {
    meta:
        description = "Detects .NET XML/DataContract serialization"
        severity = "High"
        id = "NETSharpXML_4620290a-5434-40ee-8cb0-593617f29cd9"
    strings:
        $pattern_0 = { 797065 }
        $pattern_1 = { 3c3f786d6c }
        $pattern_2 = { 786d6c6e733a69 }
        $keyword_0 = "System.Xml"
        $keyword_1 = "test"
        $encoded_utf16be_0 = { 007900700065 }
        $encoded_utf16be_1 = { 003c003f0078006d006c }
        $encoded_utf16be_2 = { 0078006d006c006e0073003a0069 }
        $encoded_gzip_base64_0 = { 4834734941414141414141412f367373534155413747614774674d414141413d }
        $encoded_gzip_base64_1 = { 4834734941414141414141412f374f7872386a4e41514163537737454251414141413d3d }
        $encoded_gzip_base64_2 = { 4834734941414141414141412f3676497a636b7274736f4541456157796a594841414141 }
        $encoded_rot13_0 = { 6c6372 }
        $encoded_rot13_1 = { 3c3f6b7a79 }
        $encoded_rot13_2 = { 6b7a7961663a76 }
        $encoded_base64_offset_0 = { 35634755 }
        $encoded_base64_offset_1 = { 38503368746241 }
        $encoded_base64_offset_2 = { 3462577875637a7070 }
        $encoded_raw_0 = { 797065 }
        $encoded_raw_1 = { 3c3f786d6c }
        $encoded_raw_2 = { 786d6c6e733a69 }
        $encoded_zlib_0 = { 789cab2c48050002b3014f }
        $encoded_zlib_1 = { 789cb3b1afc8cd010004db01cd }
        $encoded_zlib_2 = { 789cabc8cdc92bb6ca04000be702d6 }
        $encoded_base64_0 = { 6558426c }
        $encoded_base64_1 = { 504439346257773d }
        $encoded_base64_2 = { 65473173626e4d3661513d3d }
        $encoded_utf16le_0 = { 790070006500 }
        $encoded_utf16le_1 = { 3c003f0078006d006c00 }
        $encoded_utf16le_2 = { 78006d006c006e0073003a006900 }
        $encoded_url_0 = { 797065 }
        $encoded_url_1 = { 253343253346786d6c }
        $encoded_url_2 = { 786d6c6e7325334169 }
        $encoded_hex_0 = { 373937303635 }
        $encoded_hex_1 = { 33633366373836643663 }
        $encoded_hex_2 = { 3738366436633665373333613639 }
    condition:
        any of ($pattern_*) or
        any of ($encoded_*) and
        any of ($keyword_*)
}
