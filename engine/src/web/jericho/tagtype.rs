//! Jericho's tag types, fixed to ZAP's registration: the defaults, Microsoft conditional comments,
//! PHP (without the short `<?` tag) and Mason.

/// A Jericho `StartTagType` or `EndTagType`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum TagType {
    Unregistered,
    Normal,
    Comment,
    XmlDeclaration,
    XmlProcessingInstruction,
    DoctypeDeclaration,
    MarkupDeclaration,
    CdataSection,
    ServerCommon,
    ServerCommonEscaped,
    ServerCommonComment,
    MsDownlevelHiddenIf,
    MsDownlevelHiddenEndif,
    MsDownlevelRevealedIf,
    MsDownlevelRevealedEndif,
    MsDownlevelRevealedValidatingIf,
    MsDownlevelRevealedValidatingSimplifiedIf,
    MsDownlevelRevealedValidatingEndif,
    PhpStandard,
    PhpScript,
    MasonComponentCall,
    MasonComponentCalledWithContent,
    MasonNamedBlock,
    EndUnregistered,
    EndNormal,
    EndMasonComponentCalledWithContent,
    EndMasonNamedBlock,
}

use TagType::*;

#[derive(Clone, Copy)]
struct Info {
    description: &'static str,
    start: &'static str,
    closing: &'static str,
    server: bool,
    end_type: Option<TagType>,
    attributes: bool,
    name_required: bool,
}

const fn info(
    description: &'static str,
    start: &'static str,
    closing: &'static str,
    server: bool,
    end_type: Option<TagType>,
) -> Info {
    Info {
        description,
        start,
        closing,
        server,
        end_type,
        attributes: false,
        name_required: false,
    }
}

const fn with(mut i: Info, attributes: bool, name_required: bool) -> Info {
    i.attributes = attributes;
    i.name_required = name_required;
    i
}

impl TagType {
    fn info(self) -> Info {
        let ms = |description, start, closing| info(description, start, closing, false, None);
        match self {
            Unregistered => info("unregistered", "<", ">", false, None),
            Normal => with(info("normal", "<", ">", false, Some(EndNormal)), true, true),
            Comment => info("comment", "<!--", "-->", false, None),
            XmlDeclaration => with(
                info("XML declaration", "<?xml", "?>", false, None),
                true,
                false,
            ),
            XmlProcessingInstruction => with(
                info("XML processing instruction", "<?", "?>", false, None),
                false,
                true,
            ),
            DoctypeDeclaration => info("document type declaration", "<!doctype", ">", false, None),
            MarkupDeclaration => with(
                info("markup declaration", "<!", ">", false, None),
                false,
                true,
            ),
            CdataSection => info("CDATA section", "<![cdata[", "]]>", false, None),
            ServerCommon => info("common server tag", "<%", "%>", true, None),
            ServerCommonEscaped => info("escaped common server tag", "<\\%", "%>", true, None),
            ServerCommonComment => info("common server comment tag", "<%--", "--%>", true, None),
            MsDownlevelHiddenIf => ms(
                "Microsoft downlevel-hidden conditional comment IF",
                "<!--[if",
                "]>",
            ),
            MsDownlevelHiddenEndif => ms(
                "Microsoft downlevel-hidden conditional comment ENDIF",
                "<![endif]-->",
                "",
            ),
            MsDownlevelRevealedIf => ms(
                "Microsoft downlevel-revealed conditional comment IF",
                "<![if",
                "]>",
            ),
            MsDownlevelRevealedEndif => ms(
                "Microsoft downlevel-revealed conditional comment ENDIF",
                "<![endif]>",
                "",
            ),
            MsDownlevelRevealedValidatingIf => ms(
                "Microsoft downlevel-revealed validating conditional comment IF",
                "<!--[if",
                "]><!-->",
            ),
            MsDownlevelRevealedValidatingSimplifiedIf => ms(
                "Microsoft downlevel-revealed validating simplified conditional comment IF",
                "<!--[if",
                "]>-->",
            ),
            MsDownlevelRevealedValidatingEndif => ms(
                "Microsoft downlevel-revealed validating conditional comment ENDIF",
                "<!--<![endif]-->",
                "",
            ),
            PhpStandard => info("PHP standard tag", "<?php", "?>", true, None),
            PhpScript => with(
                info("PHP script", "<script", ">", true, Some(EndNormal)),
                true,
                false,
            ),
            MasonComponentCall => info("mason component call", "<&", "&>", true, None),
            MasonComponentCalledWithContent => info(
                "mason component called with content",
                "<&|",
                "&>",
                true,
                Some(EndMasonComponentCalledWithContent),
            ),
            MasonNamedBlock => with(
                info(
                    "mason named block",
                    "<%",
                    ">",
                    true,
                    Some(EndMasonNamedBlock),
                ),
                false,
                true,
            ),
            EndUnregistered => info("/unregistered", "</", ">", false, None),
            EndNormal => info("/normal", "</", ">", false, None),
            EndMasonComponentCalledWithContent => info(
                "/mason component called with content",
                "</&",
                ">",
                true,
                None,
            ),
            EndMasonNamedBlock => info("/mason named block", "</%", ">", true, None),
        }
    }

    /// `TagType.getDescription()`.
    pub fn description(self) -> &'static str {
        self.info().description
    }

    pub fn is_server_tag(self) -> bool {
        self.info().server
    }

    pub fn is_start(self) -> bool {
        !matches!(
            self,
            EndUnregistered | EndNormal | EndMasonComponentCalledWithContent | EndMasonNamedBlock
        )
    }

    pub(super) fn start_delimiter(self) -> &'static str {
        self.info().start
    }

    pub(super) fn closing_delimiter(self) -> &'static str {
        self.info().closing
    }

    /// Length of `<` or `</`.
    pub(super) fn start_delimiter_prefix_len(self) -> i32 {
        if self.is_start() { 1 } else { 2 }
    }

    pub(super) fn name_prefix(self) -> &'static str {
        &self.start_delimiter()[self.start_delimiter_prefix_len() as usize..]
    }

    pub(super) fn corresponding_end_type(self) -> Option<TagType> {
        self.info().end_type
    }

    pub(super) fn has_attributes(self) -> bool {
        self.info().attributes
    }

    pub(super) fn is_name_after_prefix_required(self) -> bool {
        self.info().name_required
    }

    /// `StartTagTypeGenericImplementation.nameCharAfterPrefixAllowed`.
    pub(super) fn name_char_after_prefix_allowed(self) -> bool {
        self.name_prefix()
            .chars()
            .last()
            .is_none_or(|c| !c.is_ascii_alphabetic())
    }

    /// `EndTagTypeGenericImplementation.isStatic()`.
    pub(super) fn is_static_end(self) -> bool {
        self == EndMasonComponentCalledWithContent
    }

    /// `EndTagType.getEndTagName(startTagName)`.
    pub(super) fn end_tag_name(self, start_tag_name: &str) -> String {
        if self.is_static_end() {
            self.name_prefix().to_owned()
        } else {
            start_tag_name.to_owned()
        }
    }
}

/// The register in `TagTypeRegister`'s order: types sharing a start delimiter are listed in the order
/// the prospective iterator yields them (most recently registered first).
const REGISTER: &[(&str, &[TagType])] = &[
    ("<!--<![endif]-->", &[MsDownlevelRevealedValidatingEndif]),
    ("<![endif]-->", &[MsDownlevelHiddenEndif]),
    ("<![endif]>", &[MsDownlevelRevealedEndif]),
    ("<![cdata[", &[CdataSection]),
    ("<!doctype", &[DoctypeDeclaration]),
    (
        "<!--[if",
        &[
            MsDownlevelRevealedValidatingSimplifiedIf,
            MsDownlevelRevealedValidatingIf,
            MsDownlevelHiddenIf,
        ],
    ),
    ("<script", &[PhpScript]),
    ("<![if", &[MsDownlevelRevealedIf]),
    ("<?php", &[PhpStandard]),
    ("<?xml", &[XmlDeclaration]),
    ("<!--", &[Comment]),
    ("<%--", &[ServerCommonComment]),
    ("<\\%", &[ServerCommonEscaped]),
    ("<&|", &[MasonComponentCalledWithContent]),
    ("</&", &[EndMasonComponentCalledWithContent]),
    ("</%", &[EndMasonNamedBlock]),
    ("<!", &[MarkupDeclaration]),
    ("<?", &[XmlProcessingInstruction]),
    ("<%", &[MasonNamedBlock, ServerCommon]),
    ("<&", &[MasonComponentCall]),
    ("</", &[EndNormal, EndUnregistered]),
    ("<", &[Normal, Unregistered]),
];

/// `TagTypeRegister.ProspectiveTagTypeIterator`: every registered type whose start delimiter matches
/// the parse text at `pos`, longest delimiter first.
pub(super) fn prospective(parse_text: &[u16], pos: usize) -> impl Iterator<Item = TagType> + '_ {
    REGISTER
        .iter()
        .filter(move |(delimiter, _)| {
            let d = delimiter.as_bytes();
            pos + d.len() <= parse_text.len()
                && d.iter()
                    .zip(&parse_text[pos..])
                    .all(|(&a, &b)| u16::from(a) == b)
        })
        .flat_map(|(_, types)| types.iter().copied())
}
