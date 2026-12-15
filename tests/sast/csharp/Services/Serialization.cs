using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;
using System.Xml.Xsl;
using Newtonsoft.Json;

namespace Shop.Services;

public class Serialization
{
    public object Restore(Stream stream, string json)
    {
        var formatter = new BinaryFormatter();
        // ruleid: csharp-unsafe-deserialization
        var state = formatter.Deserialize(stream);
        // ruleid: csharp-unsafe-deserialization
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        // ok: csharp-unsafe-deserialization
        var bound = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto, SerializationBinder = new KnownTypesBinder() };
        // ok: csharp-unsafe-deserialization
        var plain = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        // ok: csharp-unsafe-deserialization
        var order = System.Text.Json.JsonSerializer.Deserialize<Order>(json);
        return JsonConvert.DeserializeObject(json, settings);
    }

    public XmlDocument Load(Stream xml, string stylesheet)
    {
        // ruleid: csharp-xml-external-entities
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        // ok: csharp-xml-external-entities
        var strict = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        var doc = new XmlDocument();
        // ruleid: csharp-xml-external-entities
        doc.XmlResolver = new XmlUrlResolver();
        // ok: csharp-xml-external-entities
        doc.XmlResolver = null;
        var xslt = new XslCompiledTransform();
        // ruleid: csharp-xslt-script
        xslt.Load(stylesheet, new XsltSettings(true, true), new XmlUrlResolver());
        // ok: csharp-xslt-script
        xslt.Load(stylesheet, XsltSettings.Default, null);
        doc.Load(XmlReader.Create(xml, strict));
        return doc;
    }
}
