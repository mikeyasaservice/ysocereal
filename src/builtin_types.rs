//! Built-in object types (until plugin loading is fixed)

use crate::core::{ObjectType, Pattern, DetectionLogic, Encoder};
use anyhow::Result;
use std::collections::HashMap;
use std::fmt::Debug;

// Macro to simplify creating built-in types
macro_rules! create_builtin_type {
    ($name:ident, $id:expr, $display:expr, $desc:expr, $patterns:expr, $keywords:expr) => {
        pub struct $name;
        
        impl ObjectType for $name {
            fn id(&self) -> &str { $id }
            fn name(&self) -> &str { $display }
            fn description(&self) -> &str { $desc }
            fn patterns(&self) -> Vec<Pattern> { $patterns }
            fn keywords(&self) -> Vec<String> { $keywords }
            
            fn generate_detection(&self, keywords: &[String], encoders: &[Box<dyn Encoder>]) -> Result<DetectionLogic> {
                let mut encoded_patterns = HashMap::new();
                
                for encoder in encoders {
                    let mut encoder_patterns = Vec::new();
                    for pattern in self.patterns() {
                        let encoded = encoder.encode(&pattern.bytes)?;
                        encoder_patterns.push(Pattern::new(encoded, format!("{} ({})", pattern.description, encoder.name())));
                    }
                    encoded_patterns.insert(encoder.id().to_string(), encoder_patterns);
                }
                
                let mut all_keywords = self.keywords();
                all_keywords.extend(keywords.iter().cloned());
                
                Ok(DetectionLogic {
                    patterns: self.patterns(),
                    keywords: all_keywords,
                    encoded_patterns,
                    metadata: HashMap::new(),
                })
            }
        }
        
        impl Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish()
            }
        }
    };
}

// YAML deserialization
create_builtin_type!(
    YamlBuiltin,
    "yaml",
    "YAML Deserialization",
    "Detects YAML deserialization attacks (PyYAML, SnakeYAML, Ruby)",
    vec![
        Pattern::new(b"!!python/".to_vec(), "PyYAML RCE"),
        Pattern::new(b"!!javax.script".to_vec(), "SnakeYAML RCE"),
        Pattern::new(b"!ruby/".to_vec(), "Ruby YAML"),
    ],
    vec!["os.system".to_string(), "eval".to_string()]
);

// Java serialization
create_builtin_type!(
    JavaObj,
    "JavaObj",
    "Java Serialization",
    "Detects Java serialized objects",
    vec![
        Pattern::new(b"\xac\xed".to_vec(), "Java serialization magic bytes"),
        Pattern::new(b"\xac\xed\x00\x05".to_vec(), "Java serialization stream"),
    ],
    vec!["java.lang.Runtime".to_string(), "ProcessBuilder".to_string()]
);

// JNDI injection
create_builtin_type!(
    JNDIObj,
    "JNDIObj",
    "JNDI Injection",
    "Detects JNDI injection patterns",
    vec![
        Pattern::new(b"${jndi:".to_vec(), "JNDI lookup"),
        Pattern::new(b"ldap://".to_vec(), "LDAP URL"),
        Pattern::new(b"rmi://".to_vec(), "RMI URL"),
    ],
    vec!["javax.naming".to_string(), "InitialContext".to_string()]
);

// PHP serialization
create_builtin_type!(
    PHPObj,
    "PHPObj",
    "PHP Object Serialization",
    "Detects PHP serialized objects",
    vec![
        Pattern::new(b"O:".to_vec(), "PHP object marker"),
        Pattern::new(b"a:".to_vec(), "PHP array marker"),
        Pattern::new(b"s:".to_vec(), "PHP string marker"),
    ],
    vec!["system".to_string(), "exec".to_string(), "passthru".to_string()]
);

// Python Pickle
create_builtin_type!(
    PythonPickle,
    "PythonPickle",
    "Python Pickle Serialization",
    "Detects Python pickle serialized objects",
    vec![
        Pattern::new(b"\x80\x04\x95".to_vec(), "Pickle protocol 4"),
        Pattern::new(b"\x80\x03".to_vec(), "Pickle protocol 3"),
        Pattern::new(b"\x80\x02".to_vec(), "Pickle protocol 2"),
        Pattern::new(b"cos\nsystem\n".to_vec(), "os.system in pickle"),
    ],
    vec!["os.system".to_string(), "subprocess".to_string(), "eval".to_string()]
);

// .NET ViewState/LosFormatter
create_builtin_type!(
    NETViewState,
    "NETViewState",
    ".NET ViewState",
    "Detects .NET ViewState/LosFormatter serialization",
    vec![
        Pattern::new(b"\xff\x01".to_vec(), "ViewState magic bytes"),
        Pattern::new(b"\xff\x01\x01".to_vec(), "ViewState with type info"),
    ],
    vec!["System.Runtime".to_string(), "ObjectStateFormatter".to_string()]
);

// Generic .NET serialization
create_builtin_type!(
    NETGeneric,
    "NETGeneric",
    ".NET Generic Type",
    "Detects .NET generic type serialization",
    vec![
        Pattern::new(b"type".to_vec(), "Type marker"),
        Pattern::new(b"System.".to_vec(), "System namespace"),
    ],
    vec!["System.Diagnostics.Process".to_string()]
);

// .NET Binary Formatter
create_builtin_type!(
    NETObject,
    "NETObject",
    ".NET Object",
    "Detects .NET BinaryFormatter serialization",
    vec![
        Pattern::new(b"\x00\x01\x00\x00\x00".to_vec(), "BinaryFormatter header"),
        Pattern::new(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff".to_vec(), "Full BinaryFormatter header"),
    ],
    vec!["System.Diagnostics.Process".to_string()]
);

// .NET JavaScript Serializer
create_builtin_type!(
    NETJavaScript,
    "NETJavaScript",
    ".NET JavaScript Serializer",
    "Detects .NET JavaScriptSerializer patterns",
    vec![
        Pattern::new(b"_type".to_vec(), "Type discriminator"),
        Pattern::new(b"__type".to_vec(), "Type field"),
    ],
    vec!["System.Web.Script".to_string()]
);

// .NET SharpBinary
create_builtin_type!(
    NETSharpBinary,
    "NETSharpBinary",
    ".NET SharpBinary",
    "Detects .NET SharpBinary serialization",
    vec![
        Pattern::new(b"\x01\x06\x01".to_vec(), "SharpBinary header"),
    ],
    vec!["System.Runtime.Serialization".to_string()]
);

// .NET DataContract
create_builtin_type!(
    NETSharpXML,
    "NETSharpXML",
    ".NET XML Serializer",
    "Detects .NET XML/DataContract serialization",
    vec![
        Pattern::new(b"ype".to_vec(), "Type marker"),
        Pattern::new(b"<?xml".to_vec(), "XML declaration"),
        Pattern::new(b"xmlns:i".to_vec(), "XML instance namespace"),
    ],
    vec!["System.Xml".to_string()]
);

// .NET SOAP
create_builtin_type!(
    NETSOAP,
    "NETSOAP",
    ".NET SOAP",
    "Detects .NET SOAP serialization",
    vec![
        Pattern::new(b"<SOAP".to_vec(), "SOAP envelope"),
        Pattern::new(b"<SOAP-ENV".to_vec(), "SOAP environment"),
    ],
    vec!["System.Runtime.Serialization".to_string()]
);

// YSoSerial.NET
create_builtin_type!(
    YSoSerialNET,
    "YSoSerialNET",
    "YSoSerial.NET",
    "Detects YSoSerial.NET payloads (UTF-16LE)",
    vec![
        Pattern::new(b"\xff\xfe".to_vec(), "UTF-16LE BOM"),
        Pattern::new(b"\xff\x01\xff\xfe".to_vec(), "ViewState with UTF-16LE"),
    ],
    vec!["ActivitySurrogateSelector".to_string(), "TypeConfuseDelegate".to_string()]
);

// Apache Struts
create_builtin_type!(
    StrutsOGNL,
    "struts",
    "Apache Struts OGNL",
    "Detects Apache Struts OGNL injection",
    vec![
        Pattern::new(b"%{".to_vec(), "OGNL expression start"),
        Pattern::new(b"@java.lang.Runtime@".to_vec(), "Runtime access"),
        Pattern::new(b"#_memberAccess".to_vec(), "Member access bypass"),
    ],
    vec!["getRuntime".to_string(), "exec".to_string()]
);

// Spring Framework
create_builtin_type!(
    Spring4Shell,
    "spring",
    "Spring4Shell",
    "Detects Spring4Shell (CVE-2022-22965) patterns",
    vec![
        Pattern::new(b"class.module.classLoader".to_vec(), "ClassLoader manipulation"),
        Pattern::new(b"springframework".to_vec(), "Spring framework"),
    ],
    vec!["getRuntime".to_string()]
);

// Ruby Marshal
create_builtin_type!(
    RubyMarshal,
    "ruby_marshal",
    "Ruby Marshal",
    "Detects Ruby Marshal serialization",
    vec![
        Pattern::new(b"\x04\x08".to_vec(), "Marshal version"),
        Pattern::new(b"\x04\x08o:".to_vec(), "Marshal object"),
    ],
    vec!["eval".to_string(), "system".to_string()]
);

pub fn get_builtin_types() -> Vec<Box<dyn ObjectType>> {
    vec![
        // Original HeySerial types
        Box::new(JavaObj),
        Box::new(JNDIObj),
        Box::new(PHPObj),
        Box::new(PythonPickle),
        
        // .NET types
        Box::new(NETGeneric),
        Box::new(NETObject),
        Box::new(NETJavaScript),
        Box::new(NETSharpBinary),
        Box::new(NETSharpXML),
        Box::new(NETSOAP),
        Box::new(NETViewState),
        Box::new(YSoSerialNET),
        
        // Modern attack vectors
        Box::new(YamlBuiltin),
        Box::new(StrutsOGNL),
        Box::new(Spring4Shell),
        Box::new(RubyMarshal),
    ]
}