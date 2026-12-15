require "nokogiri"

class XmlImport
  def parse(xml)
    # ruleid: ruby-xml-external-entities
    Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::NOENT)
  end

  def parse_block(xml)
    Nokogiri::XML(xml) do |config|
      # ruleid: ruby-xml-external-entities
      config.strict.noent
    end
  end

  def parse_safe(xml)
    # ok: ruby-xml-external-entities
    Nokogiri::XML(xml) { |config| config.strict.nonet }
  end
end
