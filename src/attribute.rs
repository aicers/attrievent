use std::str::FromStr;

use anyhow::{Result, anyhow};
use review_protocol::types::RawEventKind;
use strum_macros::{Display, EnumIter, EnumString};

/// An attribute of a raw event, one variant per [`RawEventKind`] holding
/// that kind's attribute enum.
///
/// A network raw event body can hold a value that stands for "unknown", such
/// as 0 or an empty string. Such a value is read as it is in the body, not left
/// out. `Vlan` and `ChannelVlan` differ: they have no value when their field is
/// `None`.
#[derive(Debug, PartialEq)]
pub enum RawEventAttrKind {
    Conn(ConnAttr),
    Dns(DnsAttr),
    Http(HttpAttr),
    Rdp(RdpAttr),
    Smtp(SmtpAttr),
    Ntlm(NtlmAttr),
    Kerberos(KerberosAttr),
    Ssh(SshAttr),
    DceRpc(DceRpcAttr),
    Ftp(FtpAttr),
    Mqtt(MqttAttr),
    Ldap(LdapAttr),
    Tls(TlsAttr),
    Smb(SmbAttr),
    Nfs(NfsAttr),
    Bootp(BootpAttr),
    Dhcp(DhcpAttr),
    Radius(RadiusAttr),
    MalformedDns(MalformedDnsAttr),
    Icmp(IcmpAttr),
    ProcessCreate(ProcessCreateAttr),
    FileCreateTime(FileCreateTimeAttr),
    NetworkConnect(NetworkConnectAttr),
    ProcessTerminate(ProcessTerminateAttr),
    DriverLoad(DriverLoadAttr),
    ImageLoad(ImageLoadAttr),
    CreateRemoteThread(CreateRemoteThreadAttr),
    RawAccessRead(RawAccessReadAttr),
    ProcessAccess(ProcessAccessAttr),
    FileCreate(FileCreateAttr),
    RegistryObjectAddDel(RegistryObjectAddDelAttr),
    RegistryValueSet(RegistryValueSetAttr),
    RegistryKeyRename(RegistryKeyRenameAttr),
    FileCreateStreamHash(FileCreateStreamHashAttr),
    PipeEvent(PipeEventAttr),
    DnsQuery(DnsQueryAttr),
    FileDelete(FileDeleteAttr),
    ProcessTamper(ProcessTamperAttr),
    FileDeleteDetected(FileDeleteDetectedAttr),
    SysmonServiceStateChange(SysmonServiceStateChangeAttr),
    SysmonConfigChange(SysmonConfigChangeAttr),
    SysmonError(SysmonErrorAttr),
    Amsi(AmsiAttr),
    Etw(EtwAttr),
    Netflow5(Netflow5Attr),
    Netflow9(Netflow9Attr),
    WindowsEventLog(WindowsEventLogAttr),
    Journald(JournaldAttr),
    Auditd(AuditdAttr),
    Arp(ArpAttr),
    HostState(HostStateAttr),
    EndpointVerdict(EndpointVerdictAttr),
    MacosProcessExec(MacosProcessExecAttr),
    MacosProcessExit(MacosProcessExitAttr),
    MacosFile(MacosFileAttr),
    MacosNetwork(MacosNetworkAttr),
    MacosEvent(MacosEventAttr),
    Dhcpv6(Dhcpv6Attr),
    Ndp(NdpAttr),
}

impl RawEventAttrKind {
    /// Creates a new `RawEventAttrKind` from a raw event kind and the display
    /// name of one of that kind's attributes.
    ///
    /// # Errors
    ///
    /// Returns an error if `attr_name` is not the display name of any
    /// attribute of `raw_event_kind`.
    pub fn from_kind_and_attr_name(
        raw_event_kind: &RawEventKind,
        attr_name: &str,
    ) -> Result<RawEventAttrKind> {
        macro_rules! handle_attr {
            ($attr:ident, $type:ident) => {
                $attr::from_str(attr_name).map(RawEventAttrKind::$type)
            };
        }

        // One arm per kind and no wildcard, so that a kind added to
        // review-protocol fails to compile here until its attribute enum
        // exists.
        let parse_result = match raw_event_kind {
            RawEventKind::Conn => handle_attr!(ConnAttr, Conn),
            RawEventKind::Dns => handle_attr!(DnsAttr, Dns),
            RawEventKind::Http => handle_attr!(HttpAttr, Http),
            RawEventKind::Rdp => handle_attr!(RdpAttr, Rdp),
            RawEventKind::Smtp => handle_attr!(SmtpAttr, Smtp),
            RawEventKind::Ntlm => handle_attr!(NtlmAttr, Ntlm),
            RawEventKind::Kerberos => handle_attr!(KerberosAttr, Kerberos),
            RawEventKind::Ssh => handle_attr!(SshAttr, Ssh),
            RawEventKind::DceRpc => handle_attr!(DceRpcAttr, DceRpc),
            RawEventKind::Ftp => handle_attr!(FtpAttr, Ftp),
            RawEventKind::Mqtt => handle_attr!(MqttAttr, Mqtt),
            RawEventKind::Ldap => handle_attr!(LdapAttr, Ldap),
            RawEventKind::Tls => handle_attr!(TlsAttr, Tls),
            RawEventKind::Smb => handle_attr!(SmbAttr, Smb),
            RawEventKind::Nfs => handle_attr!(NfsAttr, Nfs),
            RawEventKind::Bootp => handle_attr!(BootpAttr, Bootp),
            RawEventKind::Dhcp => handle_attr!(DhcpAttr, Dhcp),
            RawEventKind::Radius => handle_attr!(RadiusAttr, Radius),
            RawEventKind::MalformedDns => handle_attr!(MalformedDnsAttr, MalformedDns),
            RawEventKind::Icmp => handle_attr!(IcmpAttr, Icmp),
            RawEventKind::ProcessCreate => handle_attr!(ProcessCreateAttr, ProcessCreate),
            RawEventKind::FileCreateTime => handle_attr!(FileCreateTimeAttr, FileCreateTime),
            RawEventKind::NetworkConnect => handle_attr!(NetworkConnectAttr, NetworkConnect),
            RawEventKind::ProcessTerminate => {
                handle_attr!(ProcessTerminateAttr, ProcessTerminate)
            }
            RawEventKind::DriverLoad => handle_attr!(DriverLoadAttr, DriverLoad),
            RawEventKind::ImageLoad => handle_attr!(ImageLoadAttr, ImageLoad),
            RawEventKind::CreateRemoteThread => {
                handle_attr!(CreateRemoteThreadAttr, CreateRemoteThread)
            }
            RawEventKind::RawAccessRead => handle_attr!(RawAccessReadAttr, RawAccessRead),
            RawEventKind::ProcessAccess => handle_attr!(ProcessAccessAttr, ProcessAccess),
            RawEventKind::FileCreate => handle_attr!(FileCreateAttr, FileCreate),
            RawEventKind::RegistryObjectAddDel => {
                handle_attr!(RegistryObjectAddDelAttr, RegistryObjectAddDel)
            }
            RawEventKind::RegistryValueSet => {
                handle_attr!(RegistryValueSetAttr, RegistryValueSet)
            }
            RawEventKind::RegistryKeyRename => {
                handle_attr!(RegistryKeyRenameAttr, RegistryKeyRename)
            }
            RawEventKind::FileCreateStreamHash => {
                handle_attr!(FileCreateStreamHashAttr, FileCreateStreamHash)
            }
            RawEventKind::PipeEvent => handle_attr!(PipeEventAttr, PipeEvent),
            RawEventKind::DnsQuery => handle_attr!(DnsQueryAttr, DnsQuery),
            RawEventKind::FileDelete => handle_attr!(FileDeleteAttr, FileDelete),
            RawEventKind::ProcessTamper => handle_attr!(ProcessTamperAttr, ProcessTamper),
            RawEventKind::FileDeleteDetected => {
                handle_attr!(FileDeleteDetectedAttr, FileDeleteDetected)
            }
            RawEventKind::SysmonServiceStateChange => {
                handle_attr!(SysmonServiceStateChangeAttr, SysmonServiceStateChange)
            }
            RawEventKind::SysmonConfigChange => {
                handle_attr!(SysmonConfigChangeAttr, SysmonConfigChange)
            }
            RawEventKind::SysmonError => handle_attr!(SysmonErrorAttr, SysmonError),
            RawEventKind::Amsi => handle_attr!(AmsiAttr, Amsi),
            RawEventKind::Etw => handle_attr!(EtwAttr, Etw),
            RawEventKind::Netflow5 => handle_attr!(Netflow5Attr, Netflow5),
            RawEventKind::Netflow9 => handle_attr!(Netflow9Attr, Netflow9),
            RawEventKind::WindowsEventLog => handle_attr!(WindowsEventLogAttr, WindowsEventLog),
            RawEventKind::Journald => handle_attr!(JournaldAttr, Journald),
            RawEventKind::Auditd => handle_attr!(AuditdAttr, Auditd),
            RawEventKind::Arp => handle_attr!(ArpAttr, Arp),
            RawEventKind::HostState => handle_attr!(HostStateAttr, HostState),
            RawEventKind::Dhcpv6 => handle_attr!(Dhcpv6Attr, Dhcpv6),
            RawEventKind::Ndp => handle_attr!(NdpAttr, Ndp),
            RawEventKind::EndpointVerdict => handle_attr!(EndpointVerdictAttr, EndpointVerdict),
            RawEventKind::MacosProcessExec => handle_attr!(MacosProcessExecAttr, MacosProcessExec),
            RawEventKind::MacosProcessExit => handle_attr!(MacosProcessExitAttr, MacosProcessExit),
            RawEventKind::MacosFile => handle_attr!(MacosFileAttr, MacosFile),
            RawEventKind::MacosNetwork => handle_attr!(MacosNetworkAttr, MacosNetwork),
            RawEventKind::MacosEvent => handle_attr!(MacosEventAttr, MacosEvent),
        };
        parse_result.map_err(|e| anyhow!("Unknown attribute name: {e}"))
    }
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum BootpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Operation Code")]
    Op,
    #[strum(serialize = "Hardware Type")]
    Htype,
    #[strum(serialize = "Hop Count")]
    Hops,
    #[strum(serialize = "Transaction ID")]
    Xid,
    #[strum(serialize = "Client IP")]
    CiAddr,
    #[strum(serialize = "Your IP")]
    YiAddr,
    #[strum(serialize = "Server IP")]
    SiAddr,
    #[strum(serialize = "Gateway IP")]
    GiAddr,
    #[strum(serialize = "Client Hardware IP")]
    ChAddr,
    #[strum(serialize = "Server Hostname")]
    SName,
    #[strum(serialize = "Boot Filename")]
    File,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ConnAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Connection State")]
    ConnState,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Service Name")]
    Service,
    #[strum(serialize = "Bytes Sent")]
    OrigBytes,
    #[strum(serialize = "Bytes Received")]
    RespBytes,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    /// Whether this TCP record continues an earlier record of the same
    /// connection.
    #[strum(serialize = "Continued")]
    Continued,
    /// The bytes from the originator that the sensor did not see.
    #[strum(serialize = "Missed Bytes Sent")]
    OrigMissedBytes,
    /// The bytes from the responder that the sensor did not see.
    #[strum(serialize = "Missed Bytes Received")]
    RespMissedBytes,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum DhcpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Message Type")]
    MsgType,
    #[strum(serialize = "Client IP")]
    CiAddr,
    #[strum(serialize = "Your IP")]
    YiAddr,
    #[strum(serialize = "Server IP")]
    SiAddr,
    #[strum(serialize = "Gateway IP")]
    GiAddr,
    #[strum(serialize = "Subnet Mask")]
    SubNetMask,
    #[strum(serialize = "Routers")]
    Router,
    #[strum(serialize = "Domain Name Servers")]
    DomainNameServer,
    #[strum(serialize = "Request IP")]
    ReqIpAddr,
    #[strum(serialize = "Lease Time")]
    LeaseTime,
    #[strum(serialize = "Server ID")]
    ServerId,
    #[strum(serialize = "Parameter Request List")]
    ParamReqList,
    #[strum(serialize = "Message")]
    Message,
    #[strum(serialize = "Renewal Time")]
    RenewalTime,
    #[strum(serialize = "Rebinding Time")]
    RebindingTime,
    #[strum(serialize = "Class ID List")]
    ClassId,
    #[strum(serialize = "Client ID Type")]
    ClientIdType,
    #[strum(serialize = "Client ID List")]
    ClientId,
    #[strum(serialize = "Option Code")]
    OptionCode,
    #[strum(serialize = "Option Data")]
    OptionData,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

/// Attributes of a DCE/RPC record.
///
/// Inside an SMB pipe, each record covers that open pipe rather than a
/// connection, and the pipe may have several records. Addresses and ports are
/// those of its SMB connection; both packet counts and both layer-2 byte counts
/// are 0. Duration spans the first through last DCE/RPC message in the record.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum DceRpcAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    /// The presentation context IDs, valid only within this pipe for SMB pipes.
    /// Later pipe records repeat accepted contexts and those whose response was
    /// not seen; refused contexts and requests are not repeated.
    #[strum(serialize = "Presentation Context ID")]
    ContextId,
    #[strum(serialize = "Abstract Syntax UUID")]
    AbstractSyntax,
    #[strum(serialize = "Abstract Syntax Major Version")]
    AbstractMajor,
    #[strum(serialize = "Abstract Syntax Minor Version")]
    AbstractMinor,
    #[strum(serialize = "Transfer Syntax UUID")]
    TransferSyntax,
    #[strum(serialize = "Transfer Syntax Major Version")]
    TransferMajor,
    #[strum(serialize = "Transfer Syntax Minor Version")]
    TransferMinor,
    /// The presentation context result. 0 means accepted or no response seen;
    /// in the latter case [`TransferSyntax`](Self::TransferSyntax) is all zeros.
    /// This also holds over TCP.
    #[strum(serialize = "Presentation Context Result")]
    Acceptance,
    #[strum(serialize = "Provider Rejection Reason")]
    Reason,
    /// The request context IDs, valid only within this pipe for SMB pipes.
    #[strum(serialize = "Request Context ID")]
    RequestContextId,
    #[strum(serialize = "Request Operation Number")]
    RequestOpnum,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of presentation contexts that followed the last one in the lists
    /// that [`ContextId`](Self::ContextId), [`AbstractSyntax`](Self::AbstractSyntax),
    /// [`AbstractMajor`](Self::AbstractMajor), [`AbstractMinor`](Self::AbstractMinor),
    /// [`TransferSyntax`](Self::TransferSyntax),
    /// [`TransferMajor`](Self::TransferMajor), [`TransferMinor`](Self::TransferMinor),
    /// [`Acceptance`](Self::Acceptance) and [`Reason`](Self::Reason) read. 0 means
    /// that none was left out at the end.
    #[strum(serialize = "Omitted Presentation Contexts")]
    OmittedContexts,
    /// The number of requests that followed the last one in the list that
    /// [`RequestContextId`](Self::RequestContextId) and
    /// [`RequestOpnum`](Self::RequestOpnum) read. 0 means that none was left out at
    /// the end.
    #[strum(serialize = "Omitted Requests")]
    OmittedRequests,
    /// The SMB named pipe's name from its open request; it may contain a host
    /// name. Empty over TCP or when the pipe's open was not seen.
    #[strum(serialize = "Pipe Name")]
    Pipe,
    /// The SMB session that opened the pipe. 0 over TCP.
    #[strum(serialize = "Session ID")]
    SessionId,
    /// The SMB2 file ID as text in the form of [`SmbAttr::Fid`]. All digits are
    /// 0 over TCP. Any other value identifies a pipe record, even with an empty
    /// [`Pipe`](Self::Pipe).
    #[strum(serialize = "File ID")]
    Fid,
    /// The SMB server GUID as text in the form of [`SmbAttr::Fid`]. All digits
    /// are 0 over TCP or when unknown.
    #[strum(serialize = "Server GUID")]
    ServerGuid,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum DnsAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Query")]
    Query,
    /// The values returned by [`Dns::answer_texts()`](review_protocol::types::raw_event::Dns::answer_texts),
    /// one per answer-section record, in order, excluding authority and additional records.
    #[strum(serialize = "Answer")]
    Answer,
    #[strum(serialize = "Transaction ID")]
    TransId,
    #[strum(serialize = "Round-Trip Time")]
    Rtt,
    #[strum(serialize = "Query Class")]
    QClass,
    #[strum(serialize = "Query Type")]
    QType,
    #[strum(serialize = "Response Code")]
    RCode,
    #[strum(serialize = "Authoritative Answer Flag")]
    AA,
    #[strum(serialize = "Truncation Flag")]
    TC,
    #[strum(serialize = "Recursion Desired Flag")]
    RD,
    #[strum(serialize = "Recursion Available Flag")]
    RA,
    /// The values returned by [`Dns::answer_ttls()`](review_protocol::types::raw_event::Dns::answer_ttls),
    /// one per answer-section record, in order, excluding authority and additional records.
    #[strum(serialize = "Time to live")]
    Ttl,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FtpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    /// The user sent during this [`Part`](Self::Part) of the connection, and empty
    /// if none was. [`CommandUser`](Self::CommandUser) names the user of each
    /// command.
    #[strum(serialize = "Username")]
    User,
    /// The password sent during this [`Part`](Self::Part) of the connection, and
    /// empty if none was.
    #[strum(serialize = "Password")]
    Password,
    #[strum(serialize = "Command")]
    Command,
    #[strum(serialize = "Reply Code")]
    ReplyCode,
    #[strum(serialize = "Reply Message")]
    ReplyMsg,
    #[strum(serialize = "Passive Mode Flag")]
    DataPassive,
    #[strum(serialize = "Data Channel Source IP")]
    DataOrigAddr,
    #[strum(serialize = "Data Channel Destination IP")]
    DataRespAddr,
    #[strum(serialize = "Data Channel Destination Port")]
    DataRespPort,
    #[strum(serialize = "Filename")]
    File,
    #[strum(serialize = "File Size")]
    FileSize,
    #[strum(serialize = "File ID")]
    FileId,
    /// The time of each command in nanoseconds since the Unix epoch, one value per
    /// command, in the order of `commands`. A command without a known time keeps
    /// its position as 0.
    #[strum(serialize = "Command Time")]
    CommandTime,
    /// The SHA-256 of the file each command transferred, one value per command, in
    /// the order of `commands`. A command without a known hash keeps its position
    /// as an empty string.
    #[strum(serialize = "File SHA-256")]
    FileSha256,
    /// The user logged in when each command was issued, one value per command, in
    /// the order of `commands`. A command without a known user keeps its position
    /// as an empty string. [`User`](Self::User) is the one sent during this part.
    #[strum(serialize = "Command Username")]
    CommandUser,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of this record among the records of its connection. It starts at
    /// 1, and only a record with part 1 counts as a connection. The other
    /// attributes of the event describe only this part of the connection: its
    /// duration, packets, bytes and lists.
    #[strum(serialize = "Part Number")]
    Part,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum HttpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "HTTP Method")]
    Method,
    #[strum(serialize = "Host")]
    Host,
    #[strum(serialize = "URI")]
    Uri,
    #[strum(serialize = "Referer")]
    Referer,
    #[strum(serialize = "HTTP Version")]
    Version,
    #[strum(serialize = "User Agent")]
    UserAgent,
    #[strum(serialize = "Request Length")]
    RequestLen,
    #[strum(serialize = "Response Length")]
    ResponseLen,
    #[strum(serialize = "Status Code")]
    StatusCode,
    #[strum(serialize = "Status Message")]
    StatusMsg,
    #[strum(serialize = "Username")]
    Username,
    #[strum(serialize = "Password")]
    Password,
    #[strum(serialize = "Cookie")]
    Cookie,
    #[strum(serialize = "Content Encoding")]
    ContentEncoding,
    #[strum(serialize = "Content Type")]
    ContentType,
    #[strum(serialize = "Cache Control")]
    CacheControl,
    #[strum(serialize = "Filenames")]
    Filenames,
    #[strum(serialize = "MIME Types")]
    MimeTypes,
    #[strum(serialize = "Body")]
    Body,
    #[strum(serialize = "Last State")]
    State,
    /// The SHA-256 of each file, one value per file, at the same position as in
    /// [`Filenames`](Self::Filenames). A file without a hash keeps its position as
    /// an empty string.
    #[strum(serialize = "File SHA-256")]
    FileSha256,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of files that followed the last one in the lists that
    /// [`Filenames`](Self::Filenames), [`MimeTypes`](Self::MimeTypes) and
    /// [`FileSha256`](Self::FileSha256) read. 0 means that none was left out at the
    /// end.
    #[strum(serialize = "Omitted Files")]
    OmittedFiles,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum KerberosAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Client Time")]
    ClientTime,
    #[strum(serialize = "Server Time")]
    ServerTime,
    #[strum(serialize = "Error Code")]
    ErrorCode,
    #[strum(serialize = "Client Realm")]
    ClientRealm,
    #[strum(serialize = "Client Name Type")]
    CnameType,
    #[strum(serialize = "Client Name")]
    ClientName,
    #[strum(serialize = "Realm")]
    Realm,
    #[strum(serialize = "Service Name Type")]
    SnameType,
    #[strum(serialize = "Service Name")]
    ServiceName,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum LdapAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Message ID")]
    MessageId,
    #[strum(serialize = "Version")]
    Version,
    #[strum(serialize = "Operation Code")]
    Opcode,
    #[strum(serialize = "Result Code")]
    Result,
    #[strum(serialize = "Diagnostic Message")]
    DiagnosticMessage,
    #[strum(serialize = "Object")]
    Object,
    #[strum(serialize = "Argument")]
    Argument,
    /// The time of each operation in nanoseconds since the Unix epoch, one value
    /// per operation, at the same position as in [`Opcode`](Self::Opcode). The list
    /// is empty when the times are unknown.
    #[strum(serialize = "Operation Time")]
    Times,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of operations that followed the last one in the lists that
    /// [`Opcode`](Self::Opcode), [`Result`](Self::Result),
    /// [`DiagnosticMessage`](Self::DiagnosticMessage), [`Object`](Self::Object),
    /// [`Argument`](Self::Argument) and [`Times`](Self::Times) read. 0 means that
    /// none was left out at the end.
    #[strum(serialize = "Omitted Operations")]
    OmittedOperations,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MqttAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "MQTT Protocol")]
    Protocol,
    #[strum(serialize = "Version")]
    Version,
    #[strum(serialize = "Client ID")]
    ClientId,
    #[strum(serialize = "Connection Acknowledgement Response")]
    ConnackReason,
    #[strum(serialize = "Subscription Request")]
    Subscribe,
    #[strum(serialize = "Subscription Acknowledgement Response")]
    SubackReason,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of entries that followed the last one in the lists that
    /// [`Subscribe`](Self::Subscribe) and [`SubackReason`](Self::SubackReason)
    /// read. 0 means that none was left out at the end.
    #[strum(serialize = "Omitted Subscriptions")]
    OmittedSubscriptions,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum NfsAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Read Files")]
    ReadFiles,
    #[strum(serialize = "Write Files")]
    WriteFiles,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The number of this record among the records of its connection. It starts at
    /// 1, and only a record with part 1 counts as a connection. The other
    /// attributes of the event describe only this part of the connection: its
    /// duration, packets, bytes and lists.
    #[strum(serialize = "Part Number")]
    Part,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum NtlmAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "NTLM Protocol")]
    Protocol,
    #[strum(serialize = "Username")]
    Username,
    #[strum(serialize = "Hostname")]
    Hostname,
    #[strum(serialize = "Domain Name")]
    Domainname,
    #[strum(serialize = "Success Flag")]
    Success,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RadiusAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "ID")]
    Id,
    #[strum(serialize = "Request Code")]
    Code,
    #[strum(serialize = "Response Code")]
    RespCode,
    #[strum(serialize = "Request Authenticator")]
    Auth,
    #[strum(serialize = "Response Authenticator")]
    RespAuth,
    #[strum(serialize = "Username")]
    UserName,
    #[strum(serialize = "Password")]
    UserPasswd,
    #[strum(serialize = "CHAP Response")]
    ChapPasswd,
    #[strum(serialize = "NAS IP")]
    NasIp,
    #[strum(serialize = "NAS Port")]
    NasPort,
    #[strum(serialize = "State")]
    State,
    #[strum(serialize = "NAS ID")]
    NasId,
    #[strum(serialize = "NAS Port Type")]
    NasPortType,
    #[strum(serialize = "Message")]
    Message,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RdpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Cookie")]
    Cookie,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SmbAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    /// The SMB1 or SMB2 command number. A command hidden by encryption is not left
    /// out: it reads as 65535.
    #[strum(serialize = "Command")]
    Command,
    #[strum(serialize = "Path")]
    Path,
    #[strum(serialize = "Service")]
    Service,
    /// The opened file name, or `#` followed by lowercase hexadecimal digits
    /// when the file was opened by its number instead of a name.
    #[strum(serialize = "Filename")]
    FileName,
    /// The file length reported by the open. 0 also when the open was not seen;
    /// [`Status`](Self::Status) and [`CreateAction`](Self::CreateAction) then both
    /// read as 4294967295.
    #[strum(serialize = "File Size")]
    FileSize,
    /// The opened resource type. For SMB2 and SMB3, 0 is a disk or unknown,
    /// 2 is a pipe and 3 is a printer. It is also 0 when the open was not seen;
    /// [`Status`](Self::Status) and [`CreateAction`](Self::CreateAction) then both
    /// read as 4294967295.
    #[strum(serialize = "Resource Type")]
    ResourceType,
    /// The file ID as text: the 16 bytes of `fid` in order, as 32 lowercase
    /// hexadecimal digits without separators.
    #[strum(serialize = "File ID")]
    Fid,
    #[strum(serialize = "Create Time")]
    CreateTime,
    #[strum(serialize = "Access Time")]
    AccessTime,
    #[strum(serialize = "Write Time")]
    WriteTime,
    #[strum(serialize = "Change Time")]
    ChangeTime,
    /// The negotiated dialect number, 1 for SMB1. 767 (0x02ff) means SMB2 or
    /// SMB3 with an unknown version; 0 means not even that is known.
    #[strum(serialize = "Dialect")]
    Dialect,
    /// The NT status of the final response to the command that started the record.
    /// An unknown status is not left out: it reads as 4294967295.
    #[strum(serialize = "Status")]
    Status,
    /// The session ID, or the UID in SMB1. 0 when unknown.
    #[strum(serialize = "Session ID")]
    SessionId,
    /// The tree connect ID, or the TID in SMB1. 0 when unknown.
    #[strum(serialize = "Tree ID")]
    TreeId,
    /// The account name seen in the session setup. Empty when unknown.
    #[strum(serialize = "Username")]
    User,
    /// The account domain seen in the session setup. Empty when unknown.
    #[strum(serialize = "Domain Name")]
    Domain,
    /// The access mask requested by the open. 0 when unknown.
    #[strum(serialize = "Desired Access")]
    DesiredAccess,
    /// The create disposition requested by the open. An unknown disposition is not
    /// left out: it reads as 0, which also means supersede.
    #[strum(serialize = "Create Disposition")]
    CreateDisposition,
    /// The result of the open: 0 superseded, 1 opened, 2 created, 3 overwritten.
    /// An unknown result is not left out: it reads as 4294967295.
    #[strum(serialize = "Create Action")]
    CreateAction,
    /// The bytes read during this record in requests the server answered with
    /// success.
    #[strum(serialize = "Bytes Read")]
    ReadBytes,
    /// The bytes written during this record in requests the server answered
    /// with success. Blocks cloned into the file count; a zeroed range does not.
    #[strum(serialize = "Bytes Written")]
    WriteBytes,
    /// The last new name of a rename the server accepted, or empty otherwise.
    /// A hard link requested with replacement of an existing file reads like a rename.
    #[strum(serialize = "New Filename")]
    NewFileName,
    /// Whether the server accepted a request to delete the file.
    #[strum(serialize = "Deleted")]
    Deleted,
    /// Whether SMB3 encryption or compression covering the command header
    /// prevents the content from being read.
    #[strum(serialize = "Encrypted")]
    Encrypted,
    /// Whether this is a later record of an open file, including every record
    /// whose open was not seen. A file may have several records before it closes.
    /// In a session setup record, true means not a new successful logon; a refused
    /// setup is an attempt of its own regardless of this value.
    #[strum(serialize = "Continued")]
    Continued,
    /// The ID of the lost session that this session setup replaces. 0 when unknown.
    #[strum(serialize = "Previous Session ID")]
    PreviousSessionId,
    /// The GUID of the server as text in the same form as [`Fid`](Self::Fid): its
    /// 16 bytes in order, as 32 lowercase hexadecimal digits without separators.
    /// All digits are 0 when unknown.
    #[strum(serialize = "Server GUID")]
    ServerGuid,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    /// The lowest file offset written during this record by requests answered
    /// with success.
    /// Appending writes, refused requests and requests without a seen response
    /// are left out. 18446744073709551615 means none, also for SMB1 or encrypted
    /// traffic. That value is not omitted, so a greater-than condition matches it.
    /// When the open was seen, a value below [`FileSize`](Self::FileSize) means
    /// existing content was overwritten.
    #[strum(serialize = "Lowest Write Offset")]
    MinWriteOffset,
    /// The smallest file length set during this record by requests answered
    /// with success. Refused requests and requests without a seen response
    /// are left out.
    /// 18446744073709551615 means none, also for SMB1 or encrypted traffic. That
    /// value is not omitted, so a greater-than condition matches it.
    #[strum(serialize = "New File Size")]
    SetFileSize,
    /// Whether the successful rename in [`NewFileName`](Self::NewFileName) asked
    /// to replace a file with that name, not whether one existed. Refused
    /// requests and requests without a seen response are left out. False for
    /// SMB1 or encrypted traffic.
    #[strum(serialize = "Replace on Rename")]
    RenameReplaces,
    /// The create options requested by the open, as a bit mask. 0 when unknown,
    /// and in SMB1 or encrypted traffic.
    #[strum(serialize = "Create Options")]
    CreateOptions,
    /// The file attributes reported by the open response, as a bit mask. 0 when
    /// unknown, and in SMB1 or encrypted traffic.
    #[strum(serialize = "File Attributes")]
    FileAttributes,
    /// The response's `SessionFlags` for session setup, or its `ShareFlags` for
    /// tree connect, as [`Command`](Self::Command) distinguishes. 0 for every
    /// other record, SMB1 or encrypted traffic; 0 is also a real flag value.
    #[strum(serialize = "Server Flags")]
    ServerFlags,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SmtpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Mail From")]
    MailFrom,
    #[strum(serialize = "Date")]
    Date,
    #[strum(serialize = "From")]
    From,
    #[strum(serialize = "To")]
    To,
    #[strum(serialize = "Subject")]
    Subject,
    #[strum(serialize = "Agent")]
    Agent,
    #[strum(serialize = "States")]
    State,
    /// The SHA-256 of the whole mail message, not of an attachment. Empty when
    /// unknown.
    #[strum(serialize = "Message SHA-256")]
    MessageSha256,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SshAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Client")]
    Client,
    #[strum(serialize = "Server")]
    Server,
    #[strum(serialize = "Cipher Algorithm")]
    CipherAlg,
    #[strum(serialize = "MAC Algorithms")]
    MacAlg,
    #[strum(serialize = "Compression Algorithm")]
    CompressionAlg,
    #[strum(serialize = "Kex Exchange Algorithm")]
    KexAlg,
    #[strum(serialize = "Host Key Algorithm")]
    HostKeyAlg,
    #[strum(serialize = "HASSH Algorithms")]
    HasshAlgorithms,
    #[strum(serialize = "HASSH")]
    Hassh,
    #[strum(serialize = "HASSH Server Algorithm")]
    HasshServerAlgorithms,
    #[strum(serialize = "HASSH Server")]
    HasshServer,
    #[strum(serialize = "Client Signed Host Key Algorithm")]
    ClientShka,
    #[strum(serialize = "Server Signed Host Key Algorithm")]
    ServerShka,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum TlsAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Server Name")]
    ServerName,
    #[strum(serialize = "ALPN Protocol")]
    AlpnProtocol,
    #[strum(serialize = "JA3 Fingerprint")]
    Ja3,
    #[strum(serialize = "TLS Version")]
    Version,
    #[strum(serialize = "Client Cipher Suites")]
    ClientCipherSuites,
    #[strum(serialize = "Client Extensions")]
    ClientExtensions,
    #[strum(serialize = "Cipher")]
    Cipher,
    #[strum(serialize = "Extensions")]
    Extensions,
    #[strum(serialize = "JA3S Fingerprint")]
    Ja3s,
    #[strum(serialize = "Certificate Serial Number")]
    Serial,
    #[strum(serialize = "Subject Country")]
    SubjectCountry,
    #[strum(serialize = "Subject Organization Name")]
    SubjectOrgName,
    #[strum(serialize = "Common Name")]
    SubjectCommonName,
    #[strum(serialize = "Validity Start")]
    ValidityNotBefore,
    #[strum(serialize = "Validity End")]
    ValidityNotAfter,
    #[strum(serialize = "Subject Alternative Name")]
    SubjectAltName,
    #[strum(serialize = "Issuer Country")]
    IssuerCountry,
    #[strum(serialize = "Issuer Organization Name")]
    IssuerOrgName,
    #[strum(serialize = "Issuer Organization Unit Name")]
    IssuerOrgUnitName,
    #[strum(serialize = "Issuer Common Name")]
    IssuerCommonName,
    #[strum(serialize = "Last Alert Message")]
    LastAlert,
    /// The JA4 TLS client fingerprint. Empty when unknown.
    #[strum(serialize = "JA4 Fingerprint")]
    Ja4,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

/// The attributes of a `MalformedDns` raw event, one per field of
/// [`review_protocol::types::raw_event::MalformedDns`], except that `origin` has one
/// attribute per field of [`review_protocol::types::raw_event::CaptureOrigin`].
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MalformedDnsAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Start Time")]
    StartTime,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "Transaction ID")]
    TransId,
    #[strum(serialize = "Flags")]
    Flags,
    #[strum(serialize = "Question Count")]
    QuestionCount,
    #[strum(serialize = "Answer Count")]
    AnswerCount,
    #[strum(serialize = "Authority Count")]
    AuthorityCount,
    #[strum(serialize = "Additional Count")]
    AdditionalCount,
    #[strum(serialize = "Query Count")]
    QueryCount,
    #[strum(serialize = "Response Count")]
    RespCount,
    #[strum(serialize = "Query Bytes")]
    QueryBytes,
    #[strum(serialize = "Response Bytes")]
    RespBytes,
    #[strum(serialize = "Query Body")]
    QueryBody,
    #[strum(serialize = "Response Body")]
    RespBody,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

/// The attributes of an `Icmp` raw event, one per field of
/// [`review_protocol::types::raw_event::Icmp`], except that `origin` has one
/// attribute per field of [`review_protocol::types::raw_event::CaptureOrigin`].
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum IcmpAttr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Start Time")]
    StartTime,
    #[strum(serialize = "Duration")]
    Duration,
    #[strum(serialize = "Packets Sent")]
    OrigPkts,
    #[strum(serialize = "Packets Received")]
    RespPkts,
    #[strum(serialize = "Layer 2 Bytes Sent")]
    OrigL2Bytes,
    #[strum(serialize = "Layer 2 Bytes Received")]
    RespL2Bytes,
    #[strum(serialize = "ICMP Type")]
    IcmpType,
    #[strum(serialize = "ICMP Code")]
    IcmpCode,
    #[strum(serialize = "Identifier")]
    Id,
    #[strum(serialize = "Sequence Number")]
    SeqNum,
    #[strum(serialize = "Data Length")]
    DataLen,
    #[strum(serialize = "Payload")]
    Payload,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
}

/// The attributes of a `ProcessCreate` raw event, one per field of
/// [`review_protocol::types::raw_event::ProcessCreate`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ProcessCreateAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "File Version")]
    FileVersion,
    #[strum(serialize = "Description")]
    Description,
    #[strum(serialize = "Product")]
    Product,
    #[strum(serialize = "Company")]
    Company,
    #[strum(serialize = "Original Filename")]
    OriginalFileName,
    #[strum(serialize = "Command Line")]
    CommandLine,
    #[strum(serialize = "Current Directory")]
    CurrentDirectory,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Logon GUID")]
    LogonGuid,
    #[strum(serialize = "Logon ID")]
    LogonId,
    #[strum(serialize = "Terminal Session ID")]
    TerminalSessionId,
    #[strum(serialize = "Integrity Level")]
    IntegrityLevel,
    #[strum(serialize = "Hashes")]
    Hashes,
    #[strum(serialize = "Parent Process GUID")]
    ParentProcessGuid,
    #[strum(serialize = "Parent Process ID")]
    ParentProcessId,
    #[strum(serialize = "Parent Image")]
    ParentImage,
    #[strum(serialize = "Parent Command Line")]
    ParentCommandLine,
    #[strum(serialize = "Parent User")]
    ParentUser,
    #[strum(serialize = "Logon ID Full")]
    LogonIdFull,
}

/// The attributes of a `FileCreateTime` raw event, one per field of
/// [`review_protocol::types::raw_event::FileCreateTime`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FileCreateTimeAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Creation Time")]
    CreationUtcTime,
    #[strum(serialize = "Previous Creation Time")]
    PreviousCreationUtcTime,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `NetworkConnect` raw event, one per field of
/// [`review_protocol::types::raw_event::NetworkConnect`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum NetworkConnectAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Protocol")]
    Protocol,
    #[strum(serialize = "Initiated")]
    Initiated,
    #[strum(serialize = "Source Is IPv6")]
    SourceIsIpv6,
    #[strum(serialize = "Source IP")]
    SourceIp,
    #[strum(serialize = "Source Hostname")]
    SourceHostname,
    #[strum(serialize = "Source Port")]
    SourcePort,
    #[strum(serialize = "Source Port Name")]
    SourcePortName,
    #[strum(serialize = "Destination Is IPv6")]
    DestinationIsIpv6,
    #[strum(serialize = "Destination IP")]
    DestinationIp,
    #[strum(serialize = "Destination Hostname")]
    DestinationHostname,
    #[strum(serialize = "Destination Port")]
    DestinationPort,
    #[strum(serialize = "Destination Port Name")]
    DestinationPortName,
}

/// The attributes of a `ProcessTerminate` raw event, one per field of
/// [`review_protocol::types::raw_event::ProcessTerminate`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ProcessTerminateAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `DriverLoad` raw event, one per field of
/// [`review_protocol::types::raw_event::DriverLoad`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum DriverLoadAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Image Loaded")]
    ImageLoaded,
    #[strum(serialize = "Hashes")]
    Hashes,
    #[strum(serialize = "Signed")]
    Signed,
    #[strum(serialize = "Signature")]
    Signature,
    #[strum(serialize = "Signature Status")]
    SignatureStatus,
}

/// The attributes of an `ImageLoad` raw event, one per field of
/// [`review_protocol::types::raw_event::ImageLoad`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ImageLoadAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Image Loaded")]
    ImageLoaded,
    #[strum(serialize = "File Version")]
    FileVersion,
    #[strum(serialize = "Description")]
    Description,
    #[strum(serialize = "Product")]
    Product,
    #[strum(serialize = "Company")]
    Company,
    #[strum(serialize = "Original Filename")]
    OriginalFileName,
    #[strum(serialize = "Hashes")]
    Hashes,
    #[strum(serialize = "Signed")]
    Signed,
    #[strum(serialize = "Signature")]
    Signature,
    #[strum(serialize = "Signature Status")]
    SignatureStatus,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `CreateRemoteThread` raw event, one per field of
/// [`review_protocol::types::raw_event::CreateRemoteThread`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum CreateRemoteThreadAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Source Process GUID")]
    SourceProcessGuid,
    #[strum(serialize = "Source Process ID")]
    SourceProcessId,
    #[strum(serialize = "Source Image")]
    SourceImage,
    #[strum(serialize = "Target Process GUID")]
    TargetProcessGuid,
    #[strum(serialize = "Target Process ID")]
    TargetProcessId,
    #[strum(serialize = "Target Image")]
    TargetImage,
    #[strum(serialize = "New Thread ID")]
    NewThreadId,
    #[strum(serialize = "Start Address")]
    StartAddress,
    #[strum(serialize = "Start Module")]
    StartModule,
    #[strum(serialize = "Start Function")]
    StartFunction,
    #[strum(serialize = "Source User")]
    SourceUser,
    #[strum(serialize = "Target User")]
    TargetUser,
}

/// The attributes of a `RawAccessRead` raw event, one per field of
/// [`review_protocol::types::raw_event::RawAccessRead`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RawAccessReadAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Device")]
    Device,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `ProcessAccess` raw event, one per field of
/// [`review_protocol::types::raw_event::ProcessAccess`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ProcessAccessAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Source Process GUID")]
    SourceProcessGuid,
    #[strum(serialize = "Source Process ID")]
    SourceProcessId,
    #[strum(serialize = "Source Thread ID")]
    SourceThreadId,
    #[strum(serialize = "Source Image")]
    SourceImage,
    #[strum(serialize = "Target Process GUID")]
    TargetProcessGuid,
    #[strum(serialize = "Target Process ID")]
    TargetProcessId,
    #[strum(serialize = "Target Image")]
    TargetImage,
    #[strum(serialize = "Granted Access")]
    GrantedAccess,
    #[strum(serialize = "Call Trace")]
    CallTrace,
    #[strum(serialize = "Source User")]
    SourceUser,
    #[strum(serialize = "Target User")]
    TargetUser,
}

/// The attributes of a `FileCreate` raw event, one per field of
/// [`review_protocol::types::raw_event::FileCreate`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FileCreateAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Creation Time")]
    CreationUtcTime,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `RegistryObjectAddDel` raw event, one per field of
/// [`review_protocol::types::raw_event::RegistryObjectAddDel`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RegistryObjectAddDelAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Event Type")]
    EventType,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Object")]
    TargetObject,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `RegistryValueSet` raw event, one per field of
/// [`review_protocol::types::raw_event::RegistryValueSet`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RegistryValueSetAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Event Type")]
    EventType,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Object")]
    TargetObject,
    #[strum(serialize = "Details")]
    Details,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `RegistryKeyRename` raw event, one per field of
/// [`review_protocol::types::raw_event::RegistryKeyRename`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum RegistryKeyRenameAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Event Type")]
    EventType,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Object")]
    TargetObject,
    #[strum(serialize = "New Name")]
    NewName,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `FileCreateStreamHash` raw event, one per field of
/// [`review_protocol::types::raw_event::FileCreateStreamHash`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FileCreateStreamHashAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Creation Time")]
    CreationUtcTime,
    #[strum(serialize = "Hashes")]
    Hash,
    #[strum(serialize = "Contents")]
    Contents,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `PipeEvent` raw event, one per field of
/// [`review_protocol::types::raw_event::PipeEvent`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum PipeEventAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Event Type")]
    EventType,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Pipe Name")]
    PipeName,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `DnsQuery` raw event, one per field of
/// [`review_protocol::types::raw_event::DnsQuery`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum DnsQueryAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Query Name")]
    QueryName,
    #[strum(serialize = "Query Status")]
    QueryStatus,
    #[strum(serialize = "Query Results")]
    QueryResults,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `FileDelete` raw event, one per field of
/// [`review_protocol::types::raw_event::FileDelete`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FileDeleteAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Hashes")]
    Hashes,
    #[strum(serialize = "Executable Flag")]
    IsExecutable,
    #[strum(serialize = "Archived Flag")]
    Archived,
}

/// The attributes of a `ProcessTamper` raw event, one per field of
/// [`review_protocol::types::raw_event::ProcessTamper`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ProcessTamperAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Tamper Type")]
    TamperType,
    #[strum(serialize = "User")]
    User,
}

/// The attributes of a `FileDeleteDetected` raw event, one per field of
/// [`review_protocol::types::raw_event::FileDeleteDetected`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum FileDeleteDetectedAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Hashes")]
    Hashes,
    #[strum(serialize = "Executable Flag")]
    IsExecutable,
}

/// The attributes of a `SysmonServiceStateChange` raw event, one per field of
/// [`review_protocol::types::raw_event::SysmonServiceStateChange`] except the
/// host header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SysmonServiceStateChangeAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "State")]
    State,
    #[strum(serialize = "Version")]
    Version,
    #[strum(serialize = "Schema Version")]
    SchemaVersion,
}

/// The attributes of a `SysmonConfigChange` raw event, one per field of
/// [`review_protocol::types::raw_event::SysmonConfigChange`] except the host
/// header `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SysmonConfigChangeAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "Configuration")]
    Configuration,
    #[strum(serialize = "Configuration File Hash")]
    ConfigurationFileHash,
}

/// The attributes of a `SysmonError` raw event, one per field of
/// [`review_protocol::types::raw_event::SysmonError`] except the host header
/// `endpoint`, which has no attribute.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum SysmonErrorAttr {
    #[strum(serialize = "Agent Name")]
    AgentName,
    #[strum(serialize = "Agent ID")]
    AgentId,
    #[strum(serialize = "ID")]
    Id,
    #[strum(serialize = "Description")]
    Description,
}

/// The attributes of an `Amsi` raw event, one per field of
/// [`review_protocol::types::raw_event::Amsi`] except the host header
/// `endpoint`, which has no attribute.
///
/// [`ContentText`](Self::ContentText) is read as unmodified text.
/// [`ContentBytes`](Self::ContentBytes) is read as lowercase hex; empty bytes
/// give an empty string. This enum computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum AmsiAttr {
    #[strum(serialize = "App Name")]
    AppName,
    #[strum(serialize = "App Family")]
    AppFamily,
    #[strum(serialize = "Content Name")]
    ContentName,
    #[strum(serialize = "Session")]
    Session,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Process Start Time")]
    ProcessStartTime,
    #[strum(serialize = "Process Image")]
    ProcessImage,
    #[strum(serialize = "User SID")]
    UserSid,
    #[strum(serialize = "Content State")]
    ContentState,
    #[strum(serialize = "Content Text")]
    ContentText,
    #[strum(serialize = "Content Bytes")]
    ContentBytes,
    #[strum(serialize = "Original Size")]
    OriginalSize,
    #[strum(serialize = "Truncated")]
    Truncated,
    #[strum(serialize = "Content SHA-256")]
    ContentSha256,
    #[strum(serialize = "Stored SHA-256")]
    StoredSha256,
    #[strum(serialize = "Suppressed Count")]
    SuppressedCount,
    #[strum(serialize = "Provider Dropped")]
    ProviderDropped,
}

/// The attributes of an `Etw` raw event, one per field of
/// [`review_protocol::types::raw_event::Etw`] except the host header
/// `endpoint`, which has no attribute.
///
/// [`ProviderGuid`](Self::ProviderGuid) is read as a lowercase hyphenated GUID.
/// [`Properties`](Self::Properties) is a single list attribute, not one
/// attribute per property. Each [`review_protocol::types::raw_event::LogField`]
/// is read as `name=value`, with text as is and bytes as lowercase hex.
/// This enum computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum EtwAttr {
    #[strum(serialize = "Provider")]
    Provider,
    #[strum(serialize = "Provider GUID")]
    ProviderGuid,
    #[strum(serialize = "Event ID")]
    EventId,
    #[strum(serialize = "Version")]
    Version,
    #[strum(serialize = "Level")]
    Level,
    #[strum(serialize = "Opcode")]
    Opcode,
    #[strum(serialize = "Task")]
    Task,
    #[strum(serialize = "Keywords")]
    Keywords,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Thread ID")]
    ThreadId,
    #[strum(serialize = "Process Start Time")]
    ProcessStartTime,
    #[strum(serialize = "Process Image")]
    ProcessImage,
    #[strum(serialize = "Properties")]
    Properties,
}

/// The attributes of a `Netflow5` raw event, one per field of
/// [`review_protocol::types::raw_event::Netflow5`].
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum Netflow5Attr {
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Next Hop IP")]
    NextHop,
    #[strum(serialize = "Input Interface")]
    Input,
    #[strum(serialize = "Output Interface")]
    Output,
    #[strum(serialize = "Packets")]
    DPkts,
    #[strum(serialize = "Bytes")]
    DOctets,
    #[strum(serialize = "First Packet Time")]
    First,
    #[strum(serialize = "Last Packet Time")]
    Last,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "TCP Flags")]
    TcpFlags,
    #[strum(serialize = "Protocol Number")]
    Prot,
    #[strum(serialize = "Type Of Service")]
    Tos,
    #[strum(serialize = "Source AS Number")]
    SrcAs,
    #[strum(serialize = "Destination AS Number")]
    DstAs,
    #[strum(serialize = "Source Prefix Mask")]
    SrcMask,
    #[strum(serialize = "Destination Prefix Mask")]
    DstMask,
    #[strum(serialize = "Sequence Number")]
    Sequence,
    #[strum(serialize = "Engine Type")]
    EngineType,
    #[strum(serialize = "Engine ID")]
    EngineId,
    #[strum(serialize = "Sampling Mode")]
    SamplingMode,
    #[strum(serialize = "Sampling Rate")]
    SamplingRate,
}

/// The attributes of a `Netflow9` raw event, one per field of
/// [`review_protocol::types::raw_event::Netflow9`].
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum Netflow9Attr {
    #[strum(serialize = "Sequence Number")]
    Sequence,
    #[strum(serialize = "Source ID")]
    SourceId,
    #[strum(serialize = "Template ID")]
    TemplateId,
    #[strum(serialize = "Source IP")]
    SrcAddr,
    #[strum(serialize = "Source Port")]
    SrcPort,
    #[strum(serialize = "Destination IP")]
    DstAddr,
    #[strum(serialize = "Destination Port")]
    DstPort,
    #[strum(serialize = "Protocol Number")]
    Proto,
    #[strum(serialize = "Contents")]
    Contents,
}

/// The attributes of a `WindowsEventLog` raw event, one per field of
/// [`review_protocol::types::raw_event::WindowsEventLog`] except the host
/// header `endpoint`, which has no attribute.
///
/// The list field `event_data` is a single attribute, not one per element.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum WindowsEventLogAttr {
    #[strum(serialize = "Channel")]
    Channel,
    #[strum(serialize = "Provider")]
    Provider,
    #[strum(serialize = "Event ID")]
    EventId,
    #[strum(serialize = "Version")]
    Version,
    #[strum(serialize = "Level")]
    Level,
    #[strum(serialize = "Task")]
    Task,
    #[strum(serialize = "Opcode")]
    Opcode,
    #[strum(serialize = "Keywords")]
    Keywords,
    #[strum(serialize = "Record ID")]
    RecordId,
    #[strum(serialize = "Computer")]
    Computer,
    #[strum(serialize = "User SID")]
    UserSid,
    #[strum(serialize = "Event Data")]
    EventData,
    #[strum(serialize = "User Data XML")]
    UserDataXml,
}

/// The attributes of a `Journald` raw event, one per field of
/// [`review_protocol::types::raw_event::Journald`] except the host header
/// `endpoint`, which has no attribute.
///
/// The list field `fields` is a single attribute, not one per element.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum JournaldAttr {
    #[strum(serialize = "Fields")]
    Fields,
}

/// The attributes of an `Auditd` raw event, one per field of
/// [`review_protocol::types::raw_event::Auditd`] except the host header
/// `endpoint`, which has no attribute.
///
/// The list field `records` is a single attribute, not one per element.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum AuditdAttr {
    #[strum(serialize = "Serial")]
    Serial,
    #[strum(serialize = "Records")]
    Records,
}

/// The attributes of an Arp raw event, one per field of
/// [`review_protocol::types::raw_event::Arp`], except that `origin` has one
/// attribute per field of [`review_protocol::types::raw_event::CaptureOrigin`].
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum ArpAttr {
    #[strum(serialize = "Start Time")]
    StartTime,
    #[strum(serialize = "Operation")]
    Op,
    #[strum(serialize = "Sender MAC")]
    SenderMac,
    #[strum(serialize = "Sender IP")]
    SenderIp,
    #[strum(serialize = "Target MAC")]
    TargetMac,
    #[strum(serialize = "Target IP")]
    TargetIp,
    /// The VLAN ID of the original network, `origin.vlan`, never the channel tag.
    /// Has no value when it is `None`: an untagged event must not read as VLAN 0.
    #[strum(serialize = "VLAN")]
    Vlan,
    #[strum(serialize = "Ethernet Source MAC")]
    EthSrcMac,
    #[strum(serialize = "Ethernet Destination MAC")]
    EthDstMac,
    #[strum(serialize = "Gratuitous")]
    Gratuitous,
    /// The device name of the sensor's input port as text, e.g. `0000:3b:00.0`.
    /// Always present, and empty when the sensor reported no input port.
    #[strum(serialize = "Input Port")]
    InputPort,
    /// The ID of the outermost VLAN tag, when the sensor reads that tag as a
    /// channel tag. Has no value when `origin.channel_vlan` is `None`, which must
    /// not read as VLAN 0.
    #[strum(serialize = "Channel VLAN")]
    ChannelVlan,
}

/// The empty attribute set for a host state change detection.
///
/// A host state is never emitted as a raw event target and has no
/// `RawEventBody` variant, so triage policies have no attributes to test.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum HostStateAttr {}

/// The empty attribute set for a `DHCPv6` subject detection.
///
/// This kind has no raw event body, so there are no attributes to test.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum Dhcpv6Attr {}

/// The empty attribute set for an IPv6 neighbor discovery subject detection.
///
/// This kind has no raw event body, so there are no attributes to test.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum NdpAttr {}

/// An attribute of a non-summary endpoint verdict, with rule metadata flattened.
///
/// The host header `endpoint` has no attribute. Neither do `minute` and `dropped`,
/// which occur only on summary verdicts that never become detection events.
#[derive(Debug, PartialEq, Display)]
pub enum EndpointVerdictAttr {
    /// The Verdict ID field.
    #[strum(serialize = "Verdict ID")]
    VerdictId,
    /// The Reason field.
    #[strum(serialize = "Reason")]
    Reason,
    /// The Pack SHA-256 field.
    #[strum(serialize = "Pack SHA-256")]
    PackSha256,
    /// The Pack Version field.
    #[strum(serialize = "Pack Version")]
    PackVersion,
    /// The Hog Revision field.
    #[strum(serialize = "Hog Revision")]
    HogRevision,
    /// The Rule Source field.
    #[strum(serialize = "Rule Source")]
    RuleSource,
    /// The Rule ID field.
    #[strum(serialize = "Rule ID")]
    RuleId,
    /// The Rule Version field.
    #[strum(serialize = "Rule Version")]
    RuleVersion,
    /// The Rule Title field.
    #[strum(serialize = "Rule Title")]
    RuleTitle,
    /// The Rule Severity field.
    #[strum(serialize = "Rule Severity")]
    RuleSeverity,
    /// The Rule Author field.
    #[strum(serialize = "Rule Author")]
    RuleAuthor,
    /// The Rule License field.
    #[strum(serialize = "Rule License")]
    RuleLicense,
    /// The Rule Techniques field.
    #[strum(serialize = "Rule Techniques")]
    RuleTechniques,
    /// The Rule Tactics field.
    #[strum(serialize = "Rule Tactics")]
    RuleTactics,
    /// The Matched Kind field.
    #[strum(serialize = "Matched Kind")]
    MatchedKind,
    /// The Matched Fields field.
    #[strum(serialize = "Matched Fields")]
    MatchedFields,
    /// The Value Truncated field.
    #[strum(serialize = "Value Truncated")]
    ValueTruncated,
    /// The Dedup Key field.
    #[strum(serialize = "Dedup Key")]
    DedupKey,
    /// The Process GUID field.
    #[strum(serialize = "Process GUID")]
    ProcessGuid,
    /// The Parent Process GUID field.
    #[strum(serialize = "Parent Process GUID")]
    ParentProcessGuid,
    /// The Image field.
    #[strum(serialize = "Image")]
    Image,
    /// The Target Filename field.
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    /// The SHA-256 field.
    #[strum(serialize = "SHA-256")]
    Sha256,
    /// The Event Record ID field.
    #[strum(serialize = "Event Record ID")]
    EventRecordId,
    /// The Record Truncated field.
    #[strum(serialize = "Record Truncated")]
    RecordTruncated,
    /// The Action field.
    #[strum(serialize = "Action")]
    Action,
    /// An evidence field, read only when `record` carries the matching kind;
    /// otherwise it reads nothing.
    #[strum(to_string = "Record {0}")]
    Record(EndpointVerdictRecordAttr),
}

impl EndpointVerdictAttr {
    /// Returns every verdict attribute in field order, followed by nested kind order.
    pub fn iter() -> impl Iterator<Item = Self> {
        [
            Self::VerdictId,
            Self::Reason,
            Self::PackSha256,
            Self::PackVersion,
            Self::HogRevision,
            Self::RuleSource,
            Self::RuleId,
            Self::RuleVersion,
            Self::RuleTitle,
            Self::RuleSeverity,
            Self::RuleAuthor,
            Self::RuleLicense,
            Self::RuleTechniques,
            Self::RuleTactics,
            Self::MatchedKind,
            Self::MatchedFields,
            Self::ValueTruncated,
            Self::DedupKey,
            Self::ProcessGuid,
            Self::ParentProcessGuid,
            Self::Image,
            Self::TargetFilename,
            Self::Sha256,
            Self::EventRecordId,
            Self::RecordTruncated,
            Self::Action,
        ]
        .into_iter()
        .chain(EndpointVerdictRecordAttr::iter().map(Self::Record))
    }
}

impl FromStr for EndpointVerdictAttr {
    type Err = strum::ParseError;

    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        match name {
            "Verdict ID" => Ok(Self::VerdictId),
            "Reason" => Ok(Self::Reason),
            "Pack SHA-256" => Ok(Self::PackSha256),
            "Pack Version" => Ok(Self::PackVersion),
            "Hog Revision" => Ok(Self::HogRevision),
            "Rule Source" => Ok(Self::RuleSource),
            "Rule ID" => Ok(Self::RuleId),
            "Rule Version" => Ok(Self::RuleVersion),
            "Rule Title" => Ok(Self::RuleTitle),
            "Rule Severity" => Ok(Self::RuleSeverity),
            "Rule Author" => Ok(Self::RuleAuthor),
            "Rule License" => Ok(Self::RuleLicense),
            "Rule Techniques" => Ok(Self::RuleTechniques),
            "Rule Tactics" => Ok(Self::RuleTactics),
            "Matched Kind" => Ok(Self::MatchedKind),
            "Matched Fields" => Ok(Self::MatchedFields),
            "Value Truncated" => Ok(Self::ValueTruncated),
            "Dedup Key" => Ok(Self::DedupKey),
            "Process GUID" => Ok(Self::ProcessGuid),
            "Parent Process GUID" => Ok(Self::ParentProcessGuid),
            "Image" => Ok(Self::Image),
            "Target Filename" => Ok(Self::TargetFilename),
            "SHA-256" => Ok(Self::Sha256),
            "Event Record ID" => Ok(Self::EventRecordId),
            "Record Truncated" => Ok(Self::RecordTruncated),
            "Action" => Ok(Self::Action),
            _ => name
                .strip_prefix("Record ")
                .ok_or(strum::ParseError::VariantNotFound)?
                .parse()
                .map(Self::Record),
        }
    }
}

/// An evidence record attribute reusing its kind's existing attribute enum.
///
/// Consumers read the inner field only when the verdict carries a `record` of
/// that kind, and read nothing otherwise.
#[derive(Debug, PartialEq, Display)]
pub enum EndpointVerdictRecordAttr {
    /// A `ProcessCreate` evidence attribute.
    #[strum(to_string = "ProcessCreate: {0}")]
    ProcessCreate(ProcessCreateAttr),
    /// A `FileCreateTime` evidence attribute.
    #[strum(to_string = "FileCreateTime: {0}")]
    FileCreateTime(FileCreateTimeAttr),
    /// A `NetworkConnect` evidence attribute.
    #[strum(to_string = "NetworkConnect: {0}")]
    NetworkConnect(NetworkConnectAttr),
    /// A `ProcessTerminate` evidence attribute.
    #[strum(to_string = "ProcessTerminate: {0}")]
    ProcessTerminate(ProcessTerminateAttr),
    /// A `DriverLoad` evidence attribute.
    #[strum(to_string = "DriverLoad: {0}")]
    DriverLoad(DriverLoadAttr),
    /// A `ImageLoad` evidence attribute.
    #[strum(to_string = "ImageLoad: {0}")]
    ImageLoad(ImageLoadAttr),
    /// A `CreateRemoteThread` evidence attribute.
    #[strum(to_string = "CreateRemoteThread: {0}")]
    CreateRemoteThread(CreateRemoteThreadAttr),
    /// A `RawAccessRead` evidence attribute.
    #[strum(to_string = "RawAccessRead: {0}")]
    RawAccessRead(RawAccessReadAttr),
    /// A `ProcessAccess` evidence attribute.
    #[strum(to_string = "ProcessAccess: {0}")]
    ProcessAccess(ProcessAccessAttr),
    /// A `FileCreate` evidence attribute.
    #[strum(to_string = "FileCreate: {0}")]
    FileCreate(FileCreateAttr),
    /// A `RegistryObjectAddDel` evidence attribute.
    #[strum(to_string = "RegistryObjectAddDel: {0}")]
    RegistryObjectAddDel(RegistryObjectAddDelAttr),
    /// A `RegistryValueSet` evidence attribute.
    #[strum(to_string = "RegistryValueSet: {0}")]
    RegistryValueSet(RegistryValueSetAttr),
    /// A `RegistryKeyRename` evidence attribute.
    #[strum(to_string = "RegistryKeyRename: {0}")]
    RegistryKeyRename(RegistryKeyRenameAttr),
    /// A `FileCreateStreamHash` evidence attribute.
    #[strum(to_string = "FileCreateStreamHash: {0}")]
    FileCreateStreamHash(FileCreateStreamHashAttr),
    /// A `PipeEvent` evidence attribute.
    #[strum(to_string = "PipeEvent: {0}")]
    PipeEvent(PipeEventAttr),
    /// A `DnsQuery` evidence attribute.
    #[strum(to_string = "DnsQuery: {0}")]
    DnsQuery(DnsQueryAttr),
    /// A `FileDelete` evidence attribute.
    #[strum(to_string = "FileDelete: {0}")]
    FileDelete(FileDeleteAttr),
    /// A `ProcessTamper` evidence attribute.
    #[strum(to_string = "ProcessTamper: {0}")]
    ProcessTamper(ProcessTamperAttr),
    /// A `FileDeleteDetected` evidence attribute.
    #[strum(to_string = "FileDeleteDetected: {0}")]
    FileDeleteDetected(FileDeleteDetectedAttr),
    /// A `SysmonServiceStateChange` evidence attribute.
    #[strum(to_string = "SysmonServiceStateChange: {0}")]
    SysmonServiceStateChange(SysmonServiceStateChangeAttr),
    /// A `SysmonConfigChange` evidence attribute.
    #[strum(to_string = "SysmonConfigChange: {0}")]
    SysmonConfigChange(SysmonConfigChangeAttr),
    /// A `SysmonError` evidence attribute.
    #[strum(to_string = "SysmonError: {0}")]
    SysmonError(SysmonErrorAttr),
    /// A `WindowsEventLog` evidence attribute.
    #[strum(to_string = "WindowsEventLog: {0}")]
    WindowsEventLog(WindowsEventLogAttr),
    /// A `Journald` evidence attribute.
    #[strum(to_string = "Journald: {0}")]
    Journald(JournaldAttr),
    /// An `Auditd` evidence attribute.
    #[strum(to_string = "Auditd: {0}")]
    Auditd(AuditdAttr),
    /// An `Amsi` evidence attribute.
    #[strum(to_string = "Amsi: {0}")]
    Amsi(AmsiAttr),
}

impl EndpointVerdictRecordAttr {
    /// Returns every inner attribute in record variant order and inner attribute order.
    pub fn iter() -> impl Iterator<Item = Self> {
        use strum::IntoEnumIterator;

        let mut attrs = Vec::new();
        attrs.extend(ProcessCreateAttr::iter().map(Self::ProcessCreate));
        attrs.extend(FileCreateTimeAttr::iter().map(Self::FileCreateTime));
        attrs.extend(NetworkConnectAttr::iter().map(Self::NetworkConnect));
        attrs.extend(ProcessTerminateAttr::iter().map(Self::ProcessTerminate));
        attrs.extend(DriverLoadAttr::iter().map(Self::DriverLoad));
        attrs.extend(ImageLoadAttr::iter().map(Self::ImageLoad));
        attrs.extend(CreateRemoteThreadAttr::iter().map(Self::CreateRemoteThread));
        attrs.extend(RawAccessReadAttr::iter().map(Self::RawAccessRead));
        attrs.extend(ProcessAccessAttr::iter().map(Self::ProcessAccess));
        attrs.extend(FileCreateAttr::iter().map(Self::FileCreate));
        attrs.extend(RegistryObjectAddDelAttr::iter().map(Self::RegistryObjectAddDel));
        attrs.extend(RegistryValueSetAttr::iter().map(Self::RegistryValueSet));
        attrs.extend(RegistryKeyRenameAttr::iter().map(Self::RegistryKeyRename));
        attrs.extend(FileCreateStreamHashAttr::iter().map(Self::FileCreateStreamHash));
        attrs.extend(PipeEventAttr::iter().map(Self::PipeEvent));
        attrs.extend(DnsQueryAttr::iter().map(Self::DnsQuery));
        attrs.extend(FileDeleteAttr::iter().map(Self::FileDelete));
        attrs.extend(ProcessTamperAttr::iter().map(Self::ProcessTamper));
        attrs.extend(FileDeleteDetectedAttr::iter().map(Self::FileDeleteDetected));
        attrs.extend(SysmonServiceStateChangeAttr::iter().map(Self::SysmonServiceStateChange));
        attrs.extend(SysmonConfigChangeAttr::iter().map(Self::SysmonConfigChange));
        attrs.extend(SysmonErrorAttr::iter().map(Self::SysmonError));
        attrs.extend(WindowsEventLogAttr::iter().map(Self::WindowsEventLog));
        attrs.extend(JournaldAttr::iter().map(Self::Journald));
        attrs.extend(AuditdAttr::iter().map(Self::Auditd));
        attrs.extend(AmsiAttr::iter().map(Self::Amsi));
        attrs.into_iter()
    }
}

impl FromStr for EndpointVerdictRecordAttr {
    type Err = strum::ParseError;

    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        let (kind, attr) = name
            .split_once(": ")
            .ok_or(strum::ParseError::VariantNotFound)?;
        match kind {
            "ProcessCreate" => attr.parse().map(Self::ProcessCreate),
            "FileCreateTime" => attr.parse().map(Self::FileCreateTime),
            "NetworkConnect" => attr.parse().map(Self::NetworkConnect),
            "ProcessTerminate" => attr.parse().map(Self::ProcessTerminate),
            "DriverLoad" => attr.parse().map(Self::DriverLoad),
            "ImageLoad" => attr.parse().map(Self::ImageLoad),
            "CreateRemoteThread" => attr.parse().map(Self::CreateRemoteThread),
            "RawAccessRead" => attr.parse().map(Self::RawAccessRead),
            "ProcessAccess" => attr.parse().map(Self::ProcessAccess),
            "FileCreate" => attr.parse().map(Self::FileCreate),
            "RegistryObjectAddDel" => attr.parse().map(Self::RegistryObjectAddDel),
            "RegistryValueSet" => attr.parse().map(Self::RegistryValueSet),
            "RegistryKeyRename" => attr.parse().map(Self::RegistryKeyRename),
            "FileCreateStreamHash" => attr.parse().map(Self::FileCreateStreamHash),
            "PipeEvent" => attr.parse().map(Self::PipeEvent),
            "DnsQuery" => attr.parse().map(Self::DnsQuery),
            "FileDelete" => attr.parse().map(Self::FileDelete),
            "ProcessTamper" => attr.parse().map(Self::ProcessTamper),
            "FileDeleteDetected" => attr.parse().map(Self::FileDeleteDetected),
            "SysmonServiceStateChange" => attr.parse().map(Self::SysmonServiceStateChange),
            "SysmonConfigChange" => attr.parse().map(Self::SysmonConfigChange),
            "SysmonError" => attr.parse().map(Self::SysmonError),
            "WindowsEventLog" => attr.parse().map(Self::WindowsEventLog),
            "Journald" => attr.parse().map(Self::Journald),
            "Auditd" => attr.parse().map(Self::Auditd),
            "Amsi" => attr.parse().map(Self::Amsi),
            _ => Err(strum::ParseError::VariantNotFound),
        }
    }
}

/// The attributes of a `MacosProcessExec` raw event, one per field of
/// [`review_protocol::types::raw_event::MacosProcessExec`] except the host
/// header `endpoint`, which has no attribute.
///
/// An attribute whose field is absent (`None`) has no value. It must not read
/// as an empty string, `false` or 0.
///
/// Text, booleans and integers are read as they are in the body.
/// [`PreviousProcessKey`](Self::PreviousProcessKey),
/// [`ParentProcessKey`](Self::ParentProcessKey) and
/// [`ResponsibleProcessKey`](Self::ResponsibleProcessKey) are read as lowercase
/// hexadecimal text. [`Args`](Self::Args) is a single list attribute with one
/// string per argument; its field is an empty list when absent. This enum
/// computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MacosProcessExecAttr {
    #[strum(serialize = "Action")]
    Action,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Signing ID")]
    SigningId,
    #[strum(serialize = "Team ID")]
    TeamId,
    #[strum(serialize = "Platform Binary")]
    PlatformBinary,
    #[strum(serialize = "User ID")]
    UserId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Command Line")]
    CommandLine,
    #[strum(serialize = "Arguments")]
    Args,
    #[strum(serialize = "Arguments Truncated")]
    ArgsTruncated,
    #[strum(serialize = "Current Directory")]
    CurrentDirectory,
    #[strum(serialize = "Script Path")]
    ScriptPath,
    #[strum(serialize = "TTY")]
    Tty,
    #[strum(serialize = "CDHash")]
    Cdhash,
    #[strum(serialize = "SHA-256")]
    Sha256,
    #[strum(serialize = "Quarantined")]
    Quarantined,
    #[strum(serialize = "Previous Process Key")]
    PreviousProcessKey,
    #[strum(serialize = "Parent Process Key")]
    ParentProcessKey,
    #[strum(serialize = "Parent Process ID")]
    ParentProcessId,
    #[strum(serialize = "Parent Image")]
    ParentImage,
    #[strum(serialize = "Parent Command Line")]
    ParentCommandLine,
    #[strum(serialize = "Responsible Process Key")]
    ResponsibleProcessKey,
    #[strum(serialize = "Responsible Image")]
    ResponsibleImage,
}

/// The attributes of a `MacosProcessExit` raw event, one per field of
/// [`review_protocol::types::raw_event::MacosProcessExit`] except the host
/// header `endpoint`, which has no attribute.
///
/// An attribute whose field is absent (`None`) has no value. It must not read
/// as an empty string, `false` or 0.
///
/// Text, booleans and integers are read as they are in the body.
/// [`ExitCode`](Self::ExitCode) and [`Signal`](Self::Signal) are signed. This
/// enum computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MacosProcessExitAttr {
    #[strum(serialize = "Action")]
    Action,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Signing ID")]
    SigningId,
    #[strum(serialize = "Team ID")]
    TeamId,
    #[strum(serialize = "Platform Binary")]
    PlatformBinary,
    #[strum(serialize = "User ID")]
    UserId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Exit Code")]
    ExitCode,
    #[strum(serialize = "Signal")]
    Signal,
}

/// The attributes of a `MacosFile` raw event, one per field of
/// [`review_protocol::types::raw_event::MacosFile`] except the host header
/// `endpoint`, which has no attribute.
///
/// An attribute whose field is absent (`None`) has no value. It must not read
/// as an empty string, `false` or 0.
///
/// Text, booleans and integers are read as they are in the body. This enum
/// computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MacosFileAttr {
    #[strum(serialize = "Action")]
    Action,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Signing ID")]
    SigningId,
    #[strum(serialize = "Team ID")]
    TeamId,
    #[strum(serialize = "Platform Binary")]
    PlatformBinary,
    #[strum(serialize = "User ID")]
    UserId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Target Filename")]
    TargetFilename,
    #[strum(serialize = "Previous Filename")]
    PreviousFilename,
}

/// The attributes of a `MacosNetwork` raw event, one per field of
/// [`review_protocol::types::raw_event::MacosNetwork`] except the host
/// header `endpoint`, which has no attribute.
///
/// An attribute whose field is absent (`None`) has no value. It must not read
/// as an empty string, `false` or 0.
///
/// Text, booleans, integers and IP addresses are read as they are in the body.
/// [`FlowId`](Self::FlowId) is read as lowercase hyphenated UUID text.
/// [`EndedAt`](Self::EndedAt) is an integer in nanoseconds since the Unix epoch.
/// This enum computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MacosNetworkAttr {
    #[strum(serialize = "Action")]
    Action,
    #[strum(serialize = "Flow ID")]
    FlowId,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Signing ID")]
    SigningId,
    #[strum(serialize = "Team ID")]
    TeamId,
    #[strum(serialize = "Platform Binary")]
    PlatformBinary,
    #[strum(serialize = "User ID")]
    UserId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Via Process ID")]
    ViaProcessId,
    #[strum(serialize = "Via Image")]
    ViaImage,
    #[strum(serialize = "Protocol Number")]
    Protocol,
    #[strum(serialize = "Initiated")]
    Initiated,
    #[strum(serialize = "Local IP")]
    LocalIp,
    #[strum(serialize = "Local Port")]
    LocalPort,
    #[strum(serialize = "Remote IP")]
    RemoteIp,
    #[strum(serialize = "Remote Port")]
    RemotePort,
    #[strum(serialize = "Remote Hostname")]
    RemoteHostname,
    #[strum(serialize = "DNS Query")]
    DnsQuery,
    #[strum(serialize = "DNS Count")]
    DnsCount,
    #[strum(serialize = "End Time")]
    EndedAt,
    #[strum(serialize = "Bytes In")]
    BytesIn,
    #[strum(serialize = "Bytes Out")]
    BytesOut,
}

/// The attributes of a `MacosEvent` raw event, one per field of
/// [`review_protocol::types::raw_event::MacosEvent`] except the host header
/// `endpoint`, which has no attribute.
///
/// An attribute whose field is absent (`None`) has no value. It must not read
/// as an empty string, `false` or 0.
///
/// Text, booleans and integers are read as they are in the body.
/// [`Fields`](Self::Fields) is a single list attribute, not one attribute per
/// name; its field is an empty list when absent. Each
/// [`review_protocol::types::raw_event::LogField`] is read as `name=value`, in
/// stored order and with repeated names kept, by the same rule as
/// [`EtwAttr::Properties`]: text as is and bytes as lowercase hex. This enum
/// computes no attribute values.
#[derive(Debug, EnumString, PartialEq, EnumIter, Display)]
pub enum MacosEventAttr {
    #[strum(serialize = "Senta Kind")]
    SentaKind,
    #[strum(serialize = "Event")]
    Event,
    #[strum(serialize = "Process ID")]
    ProcessId,
    #[strum(serialize = "Image")]
    Image,
    #[strum(serialize = "Signing ID")]
    SigningId,
    #[strum(serialize = "Team ID")]
    TeamId,
    #[strum(serialize = "Platform Binary")]
    PlatformBinary,
    #[strum(serialize = "User ID")]
    UserId,
    #[strum(serialize = "User")]
    User,
    #[strum(serialize = "Submitter Image")]
    SubmitterImage,
    #[strum(serialize = "Fields")]
    Fields,
}

#[cfg(test)]
mod tests {
    use std::fmt::{Debug, Display};

    use review_protocol::types::raw_event;
    use strum::IntoEnumIterator;

    use super::*;

    const INVALID_ATTR_FIELD_NAME: &str = "invalid-attr-field";
    const RAW_EVENT_KIND_COUNT: usize = 59;
    /// The kinds whose attribute enum is empty.
    const KINDS_WITHOUT_ATTRS: [RawEventKind; 3] = [
        RawEventKind::HostState,
        RawEventKind::Dhcpv6,
        RawEventKind::Ndp,
    ];
    const NETWORK_KIND_COUNT: usize = 21;
    const HOST_HEADER_VARIANT: &str = "Endpoint";
    const HOST_HEADER_NAMES: [&str; 2] = ["Endpoint", "endpoint"];

    #[test]
    fn endpoint_verdict_fields_match_protocol() {
        // No `..`: upstream field additions and removals must be accounted for.
        let _ = |body: &raw_event::EndpointVerdict| {
            let raw_event::EndpointVerdict {
                verdict_id: _,
                reason: _,
                pack_sha256: _,
                pack_version: _,
                hog_revision: _,
                matched_kind: _,
                matched_fields: _,
                value_truncated: _,
                dedup_key: _,
                process_guid: _,
                parent_process_guid: _,
                image: _,
                target_filename: _,
                sha256: _,
                event_record_id: _,
                record_truncated: _,
                action: _,
                rule: _,
                record: _,
                endpoint: _,
                minute: _,
                dropped: _,
            } = body;
        };
        let _ = |rule: &raw_event::EndpointVerdictRule| {
            let raw_event::EndpointVerdictRule {
                source: _,
                source_rule_id: _,
                source_version: _,
                title: _,
                severity: _,
                author: _,
                license: _,
                techniques: _,
                tactics: _,
            } = rule;
        };
        let expected = [
            (EndpointVerdictAttr::VerdictId, "Verdict ID"),
            (EndpointVerdictAttr::Reason, "Reason"),
            (EndpointVerdictAttr::PackSha256, "Pack SHA-256"),
            (EndpointVerdictAttr::PackVersion, "Pack Version"),
            (EndpointVerdictAttr::HogRevision, "Hog Revision"),
            (EndpointVerdictAttr::RuleSource, "Rule Source"),
            (EndpointVerdictAttr::RuleId, "Rule ID"),
            (EndpointVerdictAttr::RuleVersion, "Rule Version"),
            (EndpointVerdictAttr::RuleTitle, "Rule Title"),
            (EndpointVerdictAttr::RuleSeverity, "Rule Severity"),
            (EndpointVerdictAttr::RuleAuthor, "Rule Author"),
            (EndpointVerdictAttr::RuleLicense, "Rule License"),
            (EndpointVerdictAttr::RuleTechniques, "Rule Techniques"),
            (EndpointVerdictAttr::RuleTactics, "Rule Tactics"),
            (EndpointVerdictAttr::MatchedKind, "Matched Kind"),
            (EndpointVerdictAttr::MatchedFields, "Matched Fields"),
            (EndpointVerdictAttr::ValueTruncated, "Value Truncated"),
            (EndpointVerdictAttr::DedupKey, "Dedup Key"),
            (EndpointVerdictAttr::ProcessGuid, "Process GUID"),
            (
                EndpointVerdictAttr::ParentProcessGuid,
                "Parent Process GUID",
            ),
            (EndpointVerdictAttr::Image, "Image"),
            (EndpointVerdictAttr::TargetFilename, "Target Filename"),
            (EndpointVerdictAttr::Sha256, "SHA-256"),
            (EndpointVerdictAttr::EventRecordId, "Event Record ID"),
            (EndpointVerdictAttr::RecordTruncated, "Record Truncated"),
            (EndpointVerdictAttr::Action, "Action"),
        ];
        let mut attrs = EndpointVerdictAttr::iter();
        for (attr, name) in expected {
            assert_eq!(attr.to_string(), name);
            assert_eq!(attrs.next(), Some(attr));
        }
        assert!(attrs.all(|attr| matches!(attr, EndpointVerdictAttr::Record(_))));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn endpoint_verdict_nested_attributes_match_protocol() {
        // Both exhaustive matches must change if either record enum changes.
        let _ = |record: &raw_event::EndpointVerdictRecord| match record {
            raw_event::EndpointVerdictRecord::ProcessCreate(_) => "ProcessCreate",
            raw_event::EndpointVerdictRecord::FileCreateTime(_) => "FileCreateTime",
            raw_event::EndpointVerdictRecord::NetworkConnect(_) => "NetworkConnect",
            raw_event::EndpointVerdictRecord::ProcessTerminate(_) => "ProcessTerminate",
            raw_event::EndpointVerdictRecord::DriverLoad(_) => "DriverLoad",
            raw_event::EndpointVerdictRecord::ImageLoad(_) => "ImageLoad",
            raw_event::EndpointVerdictRecord::CreateRemoteThread(_) => "CreateRemoteThread",
            raw_event::EndpointVerdictRecord::RawAccessRead(_) => "RawAccessRead",
            raw_event::EndpointVerdictRecord::ProcessAccess(_) => "ProcessAccess",
            raw_event::EndpointVerdictRecord::FileCreate(_) => "FileCreate",
            raw_event::EndpointVerdictRecord::RegistryObjectAddDel(_) => "RegistryObjectAddDel",
            raw_event::EndpointVerdictRecord::RegistryValueSet(_) => "RegistryValueSet",
            raw_event::EndpointVerdictRecord::RegistryKeyRename(_) => "RegistryKeyRename",
            raw_event::EndpointVerdictRecord::FileCreateStreamHash(_) => "FileCreateStreamHash",
            raw_event::EndpointVerdictRecord::PipeEvent(_) => "PipeEvent",
            raw_event::EndpointVerdictRecord::DnsQuery(_) => "DnsQuery",
            raw_event::EndpointVerdictRecord::FileDelete(_) => "FileDelete",
            raw_event::EndpointVerdictRecord::ProcessTamper(_) => "ProcessTamper",
            raw_event::EndpointVerdictRecord::FileDeleteDetected(_) => "FileDeleteDetected",
            raw_event::EndpointVerdictRecord::SysmonServiceStateChange(_) => {
                "SysmonServiceStateChange"
            }
            raw_event::EndpointVerdictRecord::SysmonConfigChange(_) => "SysmonConfigChange",
            raw_event::EndpointVerdictRecord::SysmonError(_) => "SysmonError",
            raw_event::EndpointVerdictRecord::WindowsEventLog(_) => "WindowsEventLog",
            raw_event::EndpointVerdictRecord::Journald(_) => "Journald",
            raw_event::EndpointVerdictRecord::Auditd(_) => "Auditd",
            raw_event::EndpointVerdictRecord::Amsi(_) => "Amsi",
        };
        let kind_name = |attr: &EndpointVerdictRecordAttr| match attr {
            EndpointVerdictRecordAttr::ProcessCreate(_) => "ProcessCreate",
            EndpointVerdictRecordAttr::FileCreateTime(_) => "FileCreateTime",
            EndpointVerdictRecordAttr::NetworkConnect(_) => "NetworkConnect",
            EndpointVerdictRecordAttr::ProcessTerminate(_) => "ProcessTerminate",
            EndpointVerdictRecordAttr::DriverLoad(_) => "DriverLoad",
            EndpointVerdictRecordAttr::ImageLoad(_) => "ImageLoad",
            EndpointVerdictRecordAttr::CreateRemoteThread(_) => "CreateRemoteThread",
            EndpointVerdictRecordAttr::RawAccessRead(_) => "RawAccessRead",
            EndpointVerdictRecordAttr::ProcessAccess(_) => "ProcessAccess",
            EndpointVerdictRecordAttr::FileCreate(_) => "FileCreate",
            EndpointVerdictRecordAttr::RegistryObjectAddDel(_) => "RegistryObjectAddDel",
            EndpointVerdictRecordAttr::RegistryValueSet(_) => "RegistryValueSet",
            EndpointVerdictRecordAttr::RegistryKeyRename(_) => "RegistryKeyRename",
            EndpointVerdictRecordAttr::FileCreateStreamHash(_) => "FileCreateStreamHash",
            EndpointVerdictRecordAttr::PipeEvent(_) => "PipeEvent",
            EndpointVerdictRecordAttr::DnsQuery(_) => "DnsQuery",
            EndpointVerdictRecordAttr::FileDelete(_) => "FileDelete",
            EndpointVerdictRecordAttr::ProcessTamper(_) => "ProcessTamper",
            EndpointVerdictRecordAttr::FileDeleteDetected(_) => "FileDeleteDetected",
            EndpointVerdictRecordAttr::SysmonServiceStateChange(_) => "SysmonServiceStateChange",
            EndpointVerdictRecordAttr::SysmonConfigChange(_) => "SysmonConfigChange",
            EndpointVerdictRecordAttr::SysmonError(_) => "SysmonError",
            EndpointVerdictRecordAttr::WindowsEventLog(_) => "WindowsEventLog",
            EndpointVerdictRecordAttr::Journald(_) => "Journald",
            EndpointVerdictRecordAttr::Auditd(_) => "Auditd",
            EndpointVerdictRecordAttr::Amsi(_) => "Amsi",
        };
        let mut expected = Vec::new();
        macro_rules! check_nested {
            ($kind:ident, $attr:ident, $sample:ident, $name:literal) => {
                for attr in $attr::iter() {
                    let name = format!("Record {}: {attr}", stringify!($kind));
                    let nested = EndpointVerdictRecordAttr::$kind(attr);
                    assert_eq!(kind_name(&nested), stringify!($kind));
                    assert_eq!(nested.to_string(), name.strip_prefix("Record ").unwrap());
                    assert_eq!(
                        RawEventAttrKind::from_kind_and_attr_name(
                            &RawEventKind::EndpointVerdict,
                            &name
                        )
                        .unwrap(),
                        RawEventAttrKind::EndpointVerdict(EndpointVerdictAttr::Record(nested))
                    );
                    expected.push(name);
                }
                assert_eq!(
                    EndpointVerdictAttr::Record(EndpointVerdictRecordAttr::$kind($attr::$sample))
                        .to_string(),
                    concat!("Record ", stringify!($kind), ": ", $name)
                );
            };
        }
        check_nested!(ProcessCreate, ProcessCreateAttr, AgentName, "Agent Name");
        check_nested!(FileCreateTime, FileCreateTimeAttr, AgentName, "Agent Name");
        check_nested!(NetworkConnect, NetworkConnectAttr, AgentName, "Agent Name");
        check_nested!(
            ProcessTerminate,
            ProcessTerminateAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(DriverLoad, DriverLoadAttr, AgentName, "Agent Name");
        check_nested!(ImageLoad, ImageLoadAttr, AgentName, "Agent Name");
        check_nested!(
            CreateRemoteThread,
            CreateRemoteThreadAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(RawAccessRead, RawAccessReadAttr, AgentName, "Agent Name");
        check_nested!(ProcessAccess, ProcessAccessAttr, AgentName, "Agent Name");
        check_nested!(FileCreate, FileCreateAttr, AgentName, "Agent Name");
        check_nested!(
            RegistryObjectAddDel,
            RegistryObjectAddDelAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(
            RegistryValueSet,
            RegistryValueSetAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(
            RegistryKeyRename,
            RegistryKeyRenameAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(
            FileCreateStreamHash,
            FileCreateStreamHashAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(PipeEvent, PipeEventAttr, AgentName, "Agent Name");
        check_nested!(DnsQuery, DnsQueryAttr, AgentName, "Agent Name");
        check_nested!(FileDelete, FileDeleteAttr, AgentName, "Agent Name");
        check_nested!(ProcessTamper, ProcessTamperAttr, AgentName, "Agent Name");
        check_nested!(
            FileDeleteDetected,
            FileDeleteDetectedAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(
            SysmonServiceStateChange,
            SysmonServiceStateChangeAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(
            SysmonConfigChange,
            SysmonConfigChangeAttr,
            AgentName,
            "Agent Name"
        );
        check_nested!(SysmonError, SysmonErrorAttr, AgentName, "Agent Name");
        check_nested!(WindowsEventLog, WindowsEventLogAttr, Channel, "Channel");
        check_nested!(Journald, JournaldAttr, Fields, "Fields");
        check_nested!(Auditd, AuditdAttr, Serial, "Serial");
        check_nested!(Amsi, AmsiAttr, AppName, "App Name");
        let actual: Vec<String> = EndpointVerdictRecordAttr::iter()
            .map(|attr| format!("Record {attr}"))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn endpoint_verdict_rejects_invalid_names() {
        for name in [
            "",
            "unknown",
            "Endpoint",
            "endpoint",
            "Minute",
            "Dropped",
            "Record Conn: Duration",
            "Record Etw: Provider",
            "Record EndpointVerdict: Reason",
            "Record ProcessCreate: unknown",
            "Record ProcessCreate: Endpoint",
            "Record ProcessCreate: endpoint",
            "Record Amsi: Image",
            "rule ID",
            "Rule Id",
            "Rule  ID",
            " Rule ID",
            "Rule ID ",
            "record ProcessCreate: Image",
            "Record processCreate: Image",
            "Record ProcessCreate: image",
            "Record ProcessCreate:Image",
            "Record ProcessCreate:  Image",
            "Record  ProcessCreate: Image",
        ] {
            let error =
                RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::EndpointVerdict, name)
                    .unwrap_err();
            assert!(
                error.to_string().starts_with("Unknown attribute name:"),
                "{name}"
            );
        }
    }

    #[test]
    fn endpoint_verdict_shared_names_keep_existing_attributes() {
        for (name, attr) in [
            ("Image", ProcessCreateAttr::Image),
            ("Process GUID", ProcessCreateAttr::ProcessGuid),
            ("Parent Process GUID", ProcessCreateAttr::ParentProcessGuid),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::ProcessCreate, name)
                    .unwrap(),
                RawEventAttrKind::ProcessCreate(attr)
            );
        }
        assert_eq!(
            RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::FileCreate, "Target Filename")
                .unwrap(),
            RawEventAttrKind::FileCreate(FileCreateAttr::TargetFilename)
        );
    }

    /// Asserts that every display name of `A` parses, for `kind`, to the
    /// matching variant wrapped by `wrap`, that the display names are
    /// unique (and empty only for `KINDS_WITHOUT_ATTRS`), that unknown and
    /// empty names are rejected, and that no variant stands for the host
    /// header. Returns the display names.
    fn assert_attr_names_parse<A>(
        kind: RawEventKind,
        wrap: fn(A) -> RawEventAttrKind,
    ) -> Vec<String>
    where
        A: IntoEnumIterator + Display + Debug,
    {
        assert_attr_values_parse(kind, wrap, A::iter().collect())
    }

    fn assert_attr_values_parse<A: Display + Debug>(
        kind: RawEventKind,
        wrap: fn(A) -> RawEventAttrKind,
        attrs: Vec<A>,
    ) -> Vec<String> {
        let mut names: Vec<String> = attrs.iter().map(ToString::to_string).collect();
        if KINDS_WITHOUT_ATTRS.contains(&kind) {
            assert!(names.is_empty(), "{kind:?} must have no attributes");
        } else {
            assert!(!names.is_empty(), "{kind:?} has no attributes");
        }
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "{kind:?} has a duplicate display name");

        for attr in attrs {
            assert_ne!(
                format!("{attr:?}"),
                HOST_HEADER_VARIANT,
                "{kind:?} has a host header variant"
            );
            let name = attr.to_string();
            let parsed = RawEventAttrKind::from_kind_and_attr_name(&kind, &name)
                .unwrap_or_else(|e| panic!("{kind:?} rejected {name:?}: {e}"));
            assert_eq!(parsed, wrap(attr), "{kind:?} parsed {name:?} wrongly");
        }

        for name in [INVALID_ATTR_FIELD_NAME, ""] {
            assert!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                "{kind:?} accepted an unknown attribute name {name:?}"
            );
        }
        for name in HOST_HEADER_NAMES {
            assert!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                "{kind:?} accepted the host header name {name:?}"
            );
        }
        names
    }

    /// Checks the attribute names of `kind` and returns them. The match has
    /// one arm per kind and no wildcard, so a kind without a check fails to
    /// compile.
    #[allow(clippy::too_many_lines)] // One arm per kind.
    fn check_kind(kind: RawEventKind) -> Vec<String> {
        match kind {
            RawEventKind::Conn => assert_attr_names_parse(kind, RawEventAttrKind::Conn),
            RawEventKind::Dns => assert_attr_names_parse(kind, RawEventAttrKind::Dns),
            RawEventKind::Http => assert_attr_names_parse(kind, RawEventAttrKind::Http),
            RawEventKind::Rdp => assert_attr_names_parse(kind, RawEventAttrKind::Rdp),
            RawEventKind::Smtp => assert_attr_names_parse(kind, RawEventAttrKind::Smtp),
            RawEventKind::Ntlm => assert_attr_names_parse(kind, RawEventAttrKind::Ntlm),
            RawEventKind::Kerberos => assert_attr_names_parse(kind, RawEventAttrKind::Kerberos),
            RawEventKind::Ssh => assert_attr_names_parse(kind, RawEventAttrKind::Ssh),
            RawEventKind::DceRpc => assert_attr_names_parse(kind, RawEventAttrKind::DceRpc),
            RawEventKind::Ftp => assert_attr_names_parse(kind, RawEventAttrKind::Ftp),
            RawEventKind::Mqtt => assert_attr_names_parse(kind, RawEventAttrKind::Mqtt),
            RawEventKind::Ldap => assert_attr_names_parse(kind, RawEventAttrKind::Ldap),
            RawEventKind::Tls => assert_attr_names_parse(kind, RawEventAttrKind::Tls),
            RawEventKind::Smb => assert_attr_names_parse(kind, RawEventAttrKind::Smb),
            RawEventKind::Nfs => assert_attr_names_parse(kind, RawEventAttrKind::Nfs),
            RawEventKind::Bootp => assert_attr_names_parse(kind, RawEventAttrKind::Bootp),
            RawEventKind::Dhcp => assert_attr_names_parse(kind, RawEventAttrKind::Dhcp),
            RawEventKind::Radius => assert_attr_names_parse(kind, RawEventAttrKind::Radius),
            RawEventKind::MalformedDns => {
                assert_attr_names_parse(kind, RawEventAttrKind::MalformedDns)
            }
            RawEventKind::Icmp => assert_attr_names_parse(kind, RawEventAttrKind::Icmp),
            RawEventKind::ProcessCreate => {
                assert_attr_names_parse(kind, RawEventAttrKind::ProcessCreate)
            }
            RawEventKind::FileCreateTime => {
                assert_attr_names_parse(kind, RawEventAttrKind::FileCreateTime)
            }
            RawEventKind::NetworkConnect => {
                assert_attr_names_parse(kind, RawEventAttrKind::NetworkConnect)
            }
            RawEventKind::ProcessTerminate => {
                assert_attr_names_parse(kind, RawEventAttrKind::ProcessTerminate)
            }
            RawEventKind::DriverLoad => assert_attr_names_parse(kind, RawEventAttrKind::DriverLoad),
            RawEventKind::ImageLoad => assert_attr_names_parse(kind, RawEventAttrKind::ImageLoad),
            RawEventKind::CreateRemoteThread => {
                assert_attr_names_parse(kind, RawEventAttrKind::CreateRemoteThread)
            }
            RawEventKind::RawAccessRead => {
                assert_attr_names_parse(kind, RawEventAttrKind::RawAccessRead)
            }
            RawEventKind::ProcessAccess => {
                assert_attr_names_parse(kind, RawEventAttrKind::ProcessAccess)
            }
            RawEventKind::FileCreate => assert_attr_names_parse(kind, RawEventAttrKind::FileCreate),
            RawEventKind::RegistryObjectAddDel => {
                assert_attr_names_parse(kind, RawEventAttrKind::RegistryObjectAddDel)
            }
            RawEventKind::RegistryValueSet => {
                assert_attr_names_parse(kind, RawEventAttrKind::RegistryValueSet)
            }
            RawEventKind::RegistryKeyRename => {
                assert_attr_names_parse(kind, RawEventAttrKind::RegistryKeyRename)
            }
            RawEventKind::FileCreateStreamHash => {
                assert_attr_names_parse(kind, RawEventAttrKind::FileCreateStreamHash)
            }
            RawEventKind::PipeEvent => assert_attr_names_parse(kind, RawEventAttrKind::PipeEvent),
            RawEventKind::DnsQuery => assert_attr_names_parse(kind, RawEventAttrKind::DnsQuery),
            RawEventKind::FileDelete => assert_attr_names_parse(kind, RawEventAttrKind::FileDelete),
            RawEventKind::ProcessTamper => {
                assert_attr_names_parse(kind, RawEventAttrKind::ProcessTamper)
            }
            RawEventKind::FileDeleteDetected => {
                assert_attr_names_parse(kind, RawEventAttrKind::FileDeleteDetected)
            }
            RawEventKind::SysmonServiceStateChange => {
                assert_attr_names_parse(kind, RawEventAttrKind::SysmonServiceStateChange)
            }
            RawEventKind::SysmonConfigChange => {
                assert_attr_names_parse(kind, RawEventAttrKind::SysmonConfigChange)
            }
            RawEventKind::SysmonError => {
                assert_attr_names_parse(kind, RawEventAttrKind::SysmonError)
            }
            RawEventKind::Amsi => assert_attr_names_parse(kind, RawEventAttrKind::Amsi),
            RawEventKind::Etw => assert_attr_names_parse(kind, RawEventAttrKind::Etw),
            RawEventKind::Netflow5 => assert_attr_names_parse(kind, RawEventAttrKind::Netflow5),
            RawEventKind::Netflow9 => assert_attr_names_parse(kind, RawEventAttrKind::Netflow9),
            RawEventKind::WindowsEventLog => {
                assert_attr_names_parse(kind, RawEventAttrKind::WindowsEventLog)
            }
            RawEventKind::Journald => assert_attr_names_parse(kind, RawEventAttrKind::Journald),
            RawEventKind::Auditd => assert_attr_names_parse(kind, RawEventAttrKind::Auditd),
            RawEventKind::Arp => assert_attr_names_parse(kind, RawEventAttrKind::Arp),
            RawEventKind::HostState => assert_attr_names_parse(kind, RawEventAttrKind::HostState),
            RawEventKind::Dhcpv6 => assert_attr_names_parse(kind, RawEventAttrKind::Dhcpv6),
            RawEventKind::Ndp => assert_attr_names_parse(kind, RawEventAttrKind::Ndp),
            RawEventKind::EndpointVerdict => assert_attr_values_parse(
                kind,
                RawEventAttrKind::EndpointVerdict,
                EndpointVerdictAttr::iter().collect(),
            ),
            RawEventKind::MacosProcessExec => {
                assert_attr_names_parse(kind, RawEventAttrKind::MacosProcessExec)
            }
            RawEventKind::MacosProcessExit => {
                assert_attr_names_parse(kind, RawEventAttrKind::MacosProcessExit)
            }
            RawEventKind::MacosFile => assert_attr_names_parse(kind, RawEventAttrKind::MacosFile),
            RawEventKind::MacosNetwork => {
                assert_attr_names_parse(kind, RawEventAttrKind::MacosNetwork)
            }
            RawEventKind::MacosEvent => assert_attr_names_parse(kind, RawEventAttrKind::MacosEvent),
        }
    }

    /// Returns every raw event kind.
    fn all_kinds() -> Vec<RawEventKind> {
        // `RawEventKind` is serialized as an explicit `u32`, and every number
        // review-protocol assigns lies far below `u16::MAX`, so this visits
        // every kind.
        let kinds: Vec<RawEventKind> = (0..=u32::from(u16::MAX))
            .filter_map(|number| RawEventKind::try_from(number).ok())
            .collect();
        assert_eq!(kinds.len(), RAW_EVENT_KIND_COUNT);
        kinds
    }

    #[test]
    fn every_kind_parses_every_attr_name() {
        let names_by_kind: Vec<(RawEventKind, Vec<String>)> = all_kinds()
            .into_iter()
            .map(|kind| (kind, check_kind(kind)))
            .collect();

        // Every display name of any kind parses for exactly the kinds that
        // have it, so a name belonging only to another kind is rejected.
        let all_names: Vec<&String> = names_by_kind.iter().flat_map(|(_, names)| names).collect();
        for (kind, names) in &names_by_kind {
            for name in &all_names {
                assert_eq!(
                    RawEventAttrKind::from_kind_and_attr_name(kind, name).is_ok(),
                    names.contains(name),
                    "{kind:?} and {name:?}"
                );
            }
        }
    }

    /// Asserts that the display names of `A`, in declaration order, are
    /// exactly `expected`.
    fn assert_display_names<A>(expected: &[&str])
    where
        A: IntoEnumIterator + Display,
    {
        let names: Vec<String> = A::iter().map(|attr| attr.to_string()).collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn dns_attrs_have_exact_display_names() {
        assert_display_names::<DnsAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Query",
            "Answer",
            "Transaction ID",
            "Round-Trip Time",
            "Query Class",
            "Query Type",
            "Response Code",
            "Authoritative Answer Flag",
            "Truncation Flag",
            "Recursion Desired Flag",
            "Recursion Available Flag",
            "Time to live",
            "Input Port",
            "Channel VLAN",
            "VLAN",
        ]);
    }

    #[test]
    fn sysmon_amsi_etw_attrs_have_exact_display_names() {
        assert_display_names::<SysmonServiceStateChangeAttr>(&[
            "Agent Name",
            "Agent ID",
            "State",
            "Version",
            "Schema Version",
        ]);
        assert_display_names::<SysmonConfigChangeAttr>(&[
            "Agent Name",
            "Agent ID",
            "Configuration",
            "Configuration File Hash",
        ]);
        assert_display_names::<SysmonErrorAttr>(&["Agent Name", "Agent ID", "ID", "Description"]);
        assert_display_names::<AmsiAttr>(&[
            "App Name",
            "App Family",
            "Content Name",
            "Session",
            "Process ID",
            "Process Start Time",
            "Process Image",
            "User SID",
            "Content State",
            "Content Text",
            "Content Bytes",
            "Original Size",
            "Truncated",
            "Content SHA-256",
            "Stored SHA-256",
            "Suppressed Count",
            "Provider Dropped",
        ]);
        assert_display_names::<EtwAttr>(&[
            "Provider",
            "Provider GUID",
            "Event ID",
            "Version",
            "Level",
            "Opcode",
            "Task",
            "Keywords",
            "Process ID",
            "Thread ID",
            "Process Start Time",
            "Process Image",
            "Properties",
        ]);
    }

    #[test]
    fn new_attr_enums_have_exact_display_names() {
        assert_display_names::<DriverLoadAttr>(&[
            "Agent Name",
            "Agent ID",
            "Image Loaded",
            "Hashes",
            "Signed",
            "Signature",
            "Signature Status",
        ]);
        assert_display_names::<CreateRemoteThreadAttr>(&[
            "Agent Name",
            "Agent ID",
            "Source Process GUID",
            "Source Process ID",
            "Source Image",
            "Target Process GUID",
            "Target Process ID",
            "Target Image",
            "New Thread ID",
            "Start Address",
            "Start Module",
            "Start Function",
            "Source User",
            "Target User",
        ]);
        assert_display_names::<RawAccessReadAttr>(&[
            "Agent Name",
            "Agent ID",
            "Process GUID",
            "Process ID",
            "Image",
            "Device",
            "User",
        ]);
        assert_display_names::<ProcessAccessAttr>(&[
            "Agent Name",
            "Agent ID",
            "Source Process GUID",
            "Source Process ID",
            "Source Thread ID",
            "Source Image",
            "Target Process GUID",
            "Target Process ID",
            "Target Image",
            "Granted Access",
            "Call Trace",
            "Source User",
            "Target User",
        ]);
        assert_display_names::<RegistryObjectAddDelAttr>(&[
            "Agent Name",
            "Agent ID",
            "Event Type",
            "Process GUID",
            "Process ID",
            "Image",
            "Target Object",
            "User",
        ]);
        assert_display_names::<WindowsEventLogAttr>(&[
            "Channel",
            "Provider",
            "Event ID",
            "Version",
            "Level",
            "Task",
            "Opcode",
            "Keywords",
            "Record ID",
            "Computer",
            "User SID",
            "Event Data",
            "User Data XML",
        ]);
        assert_display_names::<JournaldAttr>(&["Fields"]);
        assert_display_names::<AuditdAttr>(&["Serial", "Records"]);
        assert_display_names::<ArpAttr>(&[
            "Start Time",
            "Operation",
            "Sender MAC",
            "Sender IP",
            "Target MAC",
            "Target IP",
            "VLAN",
            "Ethernet Source MAC",
            "Ethernet Destination MAC",
            "Gratuitous",
            "Input Port",
            "Channel VLAN",
        ]);
    }

    #[test]
    fn macos_attrs_have_exact_display_names() {
        assert_display_names::<MacosProcessExecAttr>(&[
            "Action",
            "Process ID",
            "Image",
            "Signing ID",
            "Team ID",
            "Platform Binary",
            "User ID",
            "User",
            "Command Line",
            "Arguments",
            "Arguments Truncated",
            "Current Directory",
            "Script Path",
            "TTY",
            "CDHash",
            "SHA-256",
            "Quarantined",
            "Previous Process Key",
            "Parent Process Key",
            "Parent Process ID",
            "Parent Image",
            "Parent Command Line",
            "Responsible Process Key",
            "Responsible Image",
        ]);
        assert_display_names::<MacosProcessExitAttr>(&[
            "Action",
            "Process ID",
            "Image",
            "Signing ID",
            "Team ID",
            "Platform Binary",
            "User ID",
            "User",
            "Exit Code",
            "Signal",
        ]);
        assert_display_names::<MacosFileAttr>(&[
            "Action",
            "Process ID",
            "Image",
            "Signing ID",
            "Team ID",
            "Platform Binary",
            "User ID",
            "User",
            "Target Filename",
            "Previous Filename",
        ]);
        assert_display_names::<MacosNetworkAttr>(&[
            "Action",
            "Flow ID",
            "Process ID",
            "Image",
            "Signing ID",
            "Team ID",
            "Platform Binary",
            "User ID",
            "User",
            "Via Process ID",
            "Via Image",
            "Protocol Number",
            "Initiated",
            "Local IP",
            "Local Port",
            "Remote IP",
            "Remote Port",
            "Remote Hostname",
            "DNS Query",
            "DNS Count",
            "End Time",
            "Bytes In",
            "Bytes Out",
        ]);
        assert_display_names::<MacosEventAttr>(&[
            "Senta Kind",
            "Event",
            "Process ID",
            "Image",
            "Signing ID",
            "Team ID",
            "Platform Binary",
            "User ID",
            "User",
            "Submitter Image",
            "Fields",
        ]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn network_attrs_have_exact_display_names() {
        assert_display_names::<ConnAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Connection State",
            "Duration",
            "Service Name",
            "Bytes Sent",
            "Bytes Received",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Continued",
            "Missed Bytes Sent",
            "Missed Bytes Received",
            "Input Port",
            "Channel VLAN",
            "VLAN",
        ]);
        assert_display_names::<TlsAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Server Name",
            "ALPN Protocol",
            "JA3 Fingerprint",
            "TLS Version",
            "Client Cipher Suites",
            "Client Extensions",
            "Cipher",
            "Extensions",
            "JA3S Fingerprint",
            "Certificate Serial Number",
            "Subject Country",
            "Subject Organization Name",
            "Common Name",
            "Validity Start",
            "Validity End",
            "Subject Alternative Name",
            "Issuer Country",
            "Issuer Organization Name",
            "Issuer Organization Unit Name",
            "Issuer Common Name",
            "Last Alert Message",
            "JA4 Fingerprint",
            "Input Port",
            "Channel VLAN",
            "VLAN",
        ]);
        assert_display_names::<HttpAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "HTTP Method",
            "Host",
            "URI",
            "Referer",
            "HTTP Version",
            "User Agent",
            "Request Length",
            "Response Length",
            "Status Code",
            "Status Message",
            "Username",
            "Password",
            "Cookie",
            "Content Encoding",
            "Content Type",
            "Cache Control",
            "Filenames",
            "MIME Types",
            "Body",
            "Last State",
            "File SHA-256",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Omitted Files",
        ]);
        assert_display_names::<FtpAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Username",
            "Password",
            "Command",
            "Reply Code",
            "Reply Message",
            "Passive Mode Flag",
            "Data Channel Source IP",
            "Data Channel Destination IP",
            "Data Channel Destination Port",
            "Filename",
            "File Size",
            "File ID",
            "Command Time",
            "File SHA-256",
            "Command Username",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Part Number",
        ]);
        assert_display_names::<SmtpAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Mail From",
            "Date",
            "From",
            "To",
            "Subject",
            "Agent",
            "States",
            "Message SHA-256",
            "Input Port",
            "Channel VLAN",
            "VLAN",
        ]);
        assert_display_names::<LdapAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Message ID",
            "Version",
            "Operation Code",
            "Result Code",
            "Diagnostic Message",
            "Object",
            "Argument",
            "Operation Time",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Omitted Operations",
        ]);
        assert_display_names::<SmbAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Command",
            "Path",
            "Service",
            "Filename",
            "File Size",
            "Resource Type",
            "File ID",
            "Create Time",
            "Access Time",
            "Write Time",
            "Change Time",
            "Dialect",
            "Status",
            "Session ID",
            "Tree ID",
            "Username",
            "Domain Name",
            "Desired Access",
            "Create Disposition",
            "Create Action",
            "Bytes Read",
            "Bytes Written",
            "New Filename",
            "Deleted",
            "Encrypted",
            "Continued",
            "Previous Session ID",
            "Server GUID",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Lowest Write Offset",
            "New File Size",
            "Replace on Rename",
            "Create Options",
            "File Attributes",
            "Server Flags",
        ]);
        assert_display_names::<DceRpcAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Presentation Context ID",
            "Abstract Syntax UUID",
            "Abstract Syntax Major Version",
            "Abstract Syntax Minor Version",
            "Transfer Syntax UUID",
            "Transfer Syntax Major Version",
            "Transfer Syntax Minor Version",
            "Presentation Context Result",
            "Provider Rejection Reason",
            "Request Context ID",
            "Request Operation Number",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Omitted Presentation Contexts",
            "Omitted Requests",
            "Pipe Name",
            "Session ID",
            "File ID",
            "Server GUID",
        ]);
        assert_display_names::<MqttAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "MQTT Protocol",
            "Version",
            "Client ID",
            "Connection Acknowledgement Response",
            "Subscription Request",
            "Subscription Acknowledgement Response",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Omitted Subscriptions",
        ]);
        assert_display_names::<NfsAttr>(&[
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol Number",
            "Duration",
            "Packets Sent",
            "Packets Received",
            "Layer 2 Bytes Sent",
            "Layer 2 Bytes Received",
            "Read Files",
            "Write Files",
            "Input Port",
            "Channel VLAN",
            "VLAN",
            "Part Number",
        ]);
    }

    #[test]
    fn capture_origin_names_belong_to_network_kinds_only() {
        let mut network_kinds = Vec::new();
        macro_rules! check_origin {
            ($($kind:ident => $attr:ident),+ $(,)?) => {$(
                for (name, attr) in [
                    ("Input Port", $attr::InputPort),
                    ("Channel VLAN", $attr::ChannelVlan),
                    ("VLAN", $attr::Vlan),
                ] {
                    assert_eq!(
                        RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::$kind, name)
                            .ok(),
                        Some(RawEventAttrKind::$kind(attr))
                    );
                }
                network_kinds.push(RawEventKind::$kind);
            )+};
        }
        check_origin!(
            Conn => ConnAttr,
            Dns => DnsAttr,
            MalformedDns => MalformedDnsAttr,
            Http => HttpAttr,
            Rdp => RdpAttr,
            Smtp => SmtpAttr,
            Ntlm => NtlmAttr,
            Kerberos => KerberosAttr,
            Ssh => SshAttr,
            DceRpc => DceRpcAttr,
            Ftp => FtpAttr,
            Mqtt => MqttAttr,
            Ldap => LdapAttr,
            Tls => TlsAttr,
            Smb => SmbAttr,
            Nfs => NfsAttr,
            Bootp => BootpAttr,
            Dhcp => DhcpAttr,
            Radius => RadiusAttr,
            Icmp => IcmpAttr,
            Arp => ArpAttr,
        );
        assert_eq!(network_kinds.len(), NETWORK_KIND_COUNT);

        let other_kinds: Vec<RawEventKind> = all_kinds()
            .into_iter()
            .filter(|kind| !network_kinds.contains(kind))
            .collect();
        assert!(other_kinds.contains(&RawEventKind::ProcessCreate));
        for kind in other_kinds {
            for name in ["Input Port", "Channel VLAN", "VLAN"] {
                assert!(
                    RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                    "{kind:?} accepted {name:?}"
                );
            }
        }
    }

    #[test]
    fn shared_network_names_resolve_to_each_kinds_own_variant() {
        for (kind, name, expected) in [
            (
                RawEventKind::Conn,
                "Continued",
                RawEventAttrKind::Conn(ConnAttr::Continued),
            ),
            (
                RawEventKind::Smb,
                "Continued",
                RawEventAttrKind::Smb(SmbAttr::Continued),
            ),
            (
                RawEventKind::Http,
                "File SHA-256",
                RawEventAttrKind::Http(HttpAttr::FileSha256),
            ),
            (
                RawEventKind::Ftp,
                "File SHA-256",
                RawEventAttrKind::Ftp(FtpAttr::FileSha256),
            ),
            (
                RawEventKind::Http,
                "Username",
                RawEventAttrKind::Http(HttpAttr::Username),
            ),
            (
                RawEventKind::Ftp,
                "Username",
                RawEventAttrKind::Ftp(FtpAttr::User),
            ),
            (
                RawEventKind::Ntlm,
                "Username",
                RawEventAttrKind::Ntlm(NtlmAttr::Username),
            ),
            (
                RawEventKind::Radius,
                "Username",
                RawEventAttrKind::Radius(RadiusAttr::UserName),
            ),
            (
                RawEventKind::Smb,
                "Username",
                RawEventAttrKind::Smb(SmbAttr::User),
            ),
            (
                RawEventKind::Ntlm,
                "Domain Name",
                RawEventAttrKind::Ntlm(NtlmAttr::Domainname),
            ),
            (
                RawEventKind::Smb,
                "Domain Name",
                RawEventAttrKind::Smb(SmbAttr::Domain),
            ),
            (
                RawEventKind::Conn,
                "VLAN",
                RawEventAttrKind::Conn(ConnAttr::Vlan),
            ),
            (
                RawEventKind::Smb,
                "VLAN",
                RawEventAttrKind::Smb(SmbAttr::Vlan),
            ),
            (
                RawEventKind::Arp,
                "VLAN",
                RawEventAttrKind::Arp(ArpAttr::Vlan),
            ),
            (
                RawEventKind::Ftp,
                "Part Number",
                RawEventAttrKind::Ftp(FtpAttr::Part),
            ),
            (
                RawEventKind::Nfs,
                "Part Number",
                RawEventAttrKind::Nfs(NfsAttr::Part),
            ),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).ok(),
                Some(expected),
                "{kind:?} parsed the shared {name:?} name wrongly"
            );
        }
        for (kind, name) in [
            (RawEventKind::Tls, "Continued"),
            (RawEventKind::Smtp, "File SHA-256"),
            (RawEventKind::Conn, "Username"),
            (RawEventKind::Http, "Command Username"),
            (RawEventKind::Conn, "Part Number"),
        ] {
            assert!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                "{kind:?} accepted {name:?}"
            );
        }
    }

    #[test]
    fn new_smb_names_resolve_to_their_own_variants() {
        for (name, expected) in [
            ("Lowest Write Offset", SmbAttr::MinWriteOffset),
            ("New File Size", SmbAttr::SetFileSize),
            ("Replace on Rename", SmbAttr::RenameReplaces),
            ("Create Options", SmbAttr::CreateOptions),
            ("File Attributes", SmbAttr::FileAttributes),
            ("Server Flags", SmbAttr::ServerFlags),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::Smb, name).ok(),
                Some(RawEventAttrKind::Smb(expected)),
                "{name} did not resolve to its SMB variant"
            );
        }
    }

    #[test]
    fn shared_smb_and_dce_rpc_names_resolve_to_their_own_variants() {
        for (kind, name, expected) in [
            (
                RawEventKind::DceRpc,
                "Pipe Name",
                RawEventAttrKind::DceRpc(DceRpcAttr::Pipe),
            ),
            (
                RawEventKind::PipeEvent,
                "Pipe Name",
                RawEventAttrKind::PipeEvent(PipeEventAttr::PipeName),
            ),
            (
                RawEventKind::Smb,
                "Session ID",
                RawEventAttrKind::Smb(SmbAttr::SessionId),
            ),
            (
                RawEventKind::DceRpc,
                "Session ID",
                RawEventAttrKind::DceRpc(DceRpcAttr::SessionId),
            ),
            (
                RawEventKind::Smb,
                "Server GUID",
                RawEventAttrKind::Smb(SmbAttr::ServerGuid),
            ),
            (
                RawEventKind::DceRpc,
                "Server GUID",
                RawEventAttrKind::DceRpc(DceRpcAttr::ServerGuid),
            ),
            (
                RawEventKind::Smb,
                "File ID",
                RawEventAttrKind::Smb(SmbAttr::Fid),
            ),
            (
                RawEventKind::DceRpc,
                "File ID",
                RawEventAttrKind::DceRpc(DceRpcAttr::Fid),
            ),
            (
                RawEventKind::Ftp,
                "File ID",
                RawEventAttrKind::Ftp(FtpAttr::FileId),
            ),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).ok(),
                Some(expected),
                "{kind:?} parsed the shared {name:?} name wrongly"
            );
        }
    }

    #[test]
    fn new_smb_and_dce_rpc_names_are_refused_by_every_other_kind() {
        for name in [
            "Lowest Write Offset",
            "New File Size",
            "Replace on Rename",
            "Create Options",
            "File Attributes",
            "Server Flags",
            "Pipe Name",
            "Session ID",
            "File ID",
            "Server GUID",
        ] {
            for kind in all_kinds() {
                let accepted = match name {
                    "Pipe Name" => matches!(&kind, RawEventKind::DceRpc | RawEventKind::PipeEvent),
                    "File ID" => matches!(
                        &kind,
                        RawEventKind::Smb | RawEventKind::DceRpc | RawEventKind::Ftp
                    ),
                    "Session ID" | "Server GUID" => {
                        matches!(&kind, RawEventKind::Smb | RawEventKind::DceRpc)
                    }
                    _ => matches!(&kind, RawEventKind::Smb),
                };
                assert_eq!(
                    RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_ok(),
                    accepted,
                    "{kind:?} accepted or refused {name:?} incorrectly"
                );
            }
        }
    }

    #[test]
    fn part_number_belongs_to_ftp_and_nfs_only() {
        let accepting: Vec<RawEventKind> = all_kinds()
            .into_iter()
            .filter(|kind| RawEventAttrKind::from_kind_and_attr_name(kind, "Part Number").is_ok())
            .collect();
        assert_eq!(accepting.len(), 2, "{accepting:?}");
        assert!(accepting.contains(&RawEventKind::Ftp));
        assert!(accepting.contains(&RawEventKind::Nfs));
    }

    #[test]
    fn omitted_count_names_belong_to_their_kind_only() {
        for (owner, name, expected) in [
            (
                RawEventKind::DceRpc,
                "Omitted Presentation Contexts",
                RawEventAttrKind::DceRpc(DceRpcAttr::OmittedContexts),
            ),
            (
                RawEventKind::DceRpc,
                "Omitted Requests",
                RawEventAttrKind::DceRpc(DceRpcAttr::OmittedRequests),
            ),
            (
                RawEventKind::Ldap,
                "Omitted Operations",
                RawEventAttrKind::Ldap(LdapAttr::OmittedOperations),
            ),
            (
                RawEventKind::Mqtt,
                "Omitted Subscriptions",
                RawEventAttrKind::Mqtt(MqttAttr::OmittedSubscriptions),
            ),
            (
                RawEventKind::Http,
                "Omitted Files",
                RawEventAttrKind::Http(HttpAttr::OmittedFiles),
            ),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&owner, name).ok(),
                Some(expected),
                "{owner:?} parsed {name:?} wrongly"
            );
            // `all_kinds` includes `Conn`.
            for kind in all_kinds().into_iter().filter(|kind| *kind != owner) {
                assert!(
                    RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                    "{kind:?} accepted {name:?}"
                );
            }
        }
    }

    #[test]
    fn logon_id_full_belongs_to_process_create_only() {
        assert_eq!(
            ProcessCreateAttr::iter().next_back(),
            Some(ProcessCreateAttr::LogonIdFull)
        );
        assert_eq!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::ProcessCreate,
                "Logon ID Full"
            )
            .ok(),
            Some(RawEventAttrKind::ProcessCreate(
                ProcessCreateAttr::LogonIdFull
            ))
        );
        assert!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::ProcessTerminate,
                "Logon ID Full"
            )
            .is_err()
        );
    }

    #[test]
    fn new_kind_attr_names_stay_with_their_kinds() {
        // A name of a new kind is rejected for an existing kind, and a name
        // of an existing kind absent from a new kind is rejected for it.
        let rejected = [
            (RawEventKind::ProcessCreate, "Content Text"),
            (RawEventKind::Amsi, "Command Line"),
            (RawEventKind::Etw, "Channel"),
            (RawEventKind::SysmonServiceStateChange, "Image"),
            (RawEventKind::SysmonConfigChange, "Image"),
            (RawEventKind::SysmonError, "Image"),
            (RawEventKind::ProcessCreate, "Granted Access"),
            (RawEventKind::ImageLoad, "Device"),
            (RawEventKind::ProcessAccess, "Command Line"),
            (RawEventKind::DriverLoad, "Command Line"),
            (RawEventKind::CreateRemoteThread, "Granted Access"),
            (RawEventKind::RawAccessRead, "Image Loaded"),
            (RawEventKind::RegistryObjectAddDel, "Details"),
            (RawEventKind::WindowsEventLog, "Agent Name"),
            (RawEventKind::Journald, "Records"),
            (RawEventKind::Auditd, "Fields"),
            (RawEventKind::Conn, "Event Data"),
            (RawEventKind::Arp, "Source IP"),
            (RawEventKind::Arp, "ICMP Type"),
            (RawEventKind::Icmp, "Sender MAC"),
            (RawEventKind::MalformedDns, "Gratuitous"),
        ];
        for (kind, name) in rejected {
            assert!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                "{kind:?} accepted {name:?}"
            );
        }
        for (kind, name, expected) in [
            (
                RawEventKind::Etw,
                "Event ID",
                RawEventAttrKind::Etw(EtwAttr::EventId),
            ),
            (
                RawEventKind::SysmonError,
                "Agent Name",
                RawEventAttrKind::SysmonError(SysmonErrorAttr::AgentName),
            ),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).ok(),
                Some(expected),
                "{kind:?} parsed the shared {name:?} name wrongly"
            );
        }
        assert_eq!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::ProcessAccess,
                "Granted Access"
            )
            .ok(),
            Some(RawEventAttrKind::ProcessAccess(
                ProcessAccessAttr::GrantedAccess
            ))
        );
        for (kind, expected) in [
            (RawEventKind::Arp, RawEventAttrKind::Arp(ArpAttr::StartTime)),
            (
                RawEventKind::Icmp,
                RawEventAttrKind::Icmp(IcmpAttr::StartTime),
            ),
            (
                RawEventKind::MalformedDns,
                RawEventAttrKind::MalformedDns(MalformedDnsAttr::StartTime),
            ),
        ] {
            assert_eq!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, "Start Time").ok(),
                Some(expected),
                "{kind:?} parsed the shared Start Time name wrongly"
            );
        }
    }

    #[test]
    fn macos_shared_names_resolve_to_each_kinds_own_variant() {
        macro_rules! check_shared {
            ($name:literal, $variant:ident: $($kind:ident => $attr:ident),+ $(,)?) => {$(
                assert_eq!(
                    RawEventAttrKind::from_kind_and_attr_name(&RawEventKind::$kind, $name).ok(),
                    Some(RawEventAttrKind::$kind($attr::$variant))
                );
            )+};
        }
        check_shared!("Action", Action:
            MacosProcessExec => MacosProcessExecAttr,
            MacosProcessExit => MacosProcessExitAttr,
            MacosFile => MacosFileAttr,
            MacosNetwork => MacosNetworkAttr,
        );
        check_shared!("Process ID", ProcessId:
            ProcessCreate => ProcessCreateAttr,
            Amsi => AmsiAttr,
            MacosProcessExec => MacosProcessExecAttr,
            MacosProcessExit => MacosProcessExitAttr,
            MacosFile => MacosFileAttr,
            MacosNetwork => MacosNetworkAttr,
            MacosEvent => MacosEventAttr,
        );
        check_shared!("Image", Image:
            ProcessCreate => ProcessCreateAttr,
            MacosProcessExec => MacosProcessExecAttr,
            MacosProcessExit => MacosProcessExitAttr,
            MacosFile => MacosFileAttr,
            MacosNetwork => MacosNetworkAttr,
            MacosEvent => MacosEventAttr,
        );
        check_shared!("Fields", Fields:
            Journald => JournaldAttr,
            MacosEvent => MacosEventAttr,
        );
    }

    #[test]
    fn macos_kinds_reject_names_they_do_not_have() {
        for (kind, name) in [
            (RawEventKind::MacosProcessExec, "Exit Code"),
            (RawEventKind::MacosProcessExec, "Process GUID"),
            (RawEventKind::MacosProcessExit, "Command Line"),
            (RawEventKind::MacosFile, "Flow ID"),
            (RawEventKind::MacosNetwork, "Target Filename"),
            (RawEventKind::MacosNetwork, "Source IP"),
            (RawEventKind::MacosEvent, "Action"),
            (RawEventKind::MacosEvent, "Properties"),
            (RawEventKind::ProcessCreate, "Signing ID"),
            (RawEventKind::Journald, "Senta Kind"),
        ] {
            assert!(
                RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                "{kind:?} accepted {name:?}"
            );
        }
        for kind in [
            RawEventKind::MacosProcessExec,
            RawEventKind::MacosProcessExit,
            RawEventKind::MacosFile,
            RawEventKind::MacosNetwork,
            RawEventKind::MacosEvent,
        ] {
            for name in [
                INVALID_ATTR_FIELD_NAME,
                "",
                "image",
                "Image ",
                "Endpoint",
                "endpoint",
            ] {
                assert!(
                    RawEventAttrKind::from_kind_and_attr_name(&kind, name).is_err(),
                    "{kind:?} accepted {name:?}"
                );
            }
        }
    }

    #[test]
    fn attr_name_of_another_kind_is_rejected() {
        assert!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::Icmp,
                &IcmpAttr::IcmpType.to_string()
            )
            .is_ok()
        );
        assert!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::Conn,
                &IcmpAttr::IcmpType.to_string()
            )
            .is_err()
        );
        assert!(
            RawEventAttrKind::from_kind_and_attr_name(
                &RawEventKind::Netflow9,
                &ProcessCreateAttr::CommandLine.to_string()
            )
            .is_err()
        );
    }

    /// Asserts that `listed` has no duplicate and holds, as a set, exactly
    /// the variants of `A`.
    fn assert_same_variants<A>(listed: &[A])
    where
        A: IntoEnumIterator + PartialEq + Debug,
    {
        for (i, variant) in listed.iter().enumerate() {
            assert!(
                !listed.iter().skip(i + 1).any(|other| other == variant),
                "{variant:?} is listed for more than one field"
            );
        }
        let all: Vec<A> = A::iter().collect();
        for variant in &all {
            assert!(listed.contains(variant), "{variant:?} has no field");
        }
        assert_eq!(listed.len(), all.len());
    }

    /// Checks that `$attr` has exactly one variant per field of
    /// `raw_event::$kind`, except the fields listed after `nested:`, which
    /// have one variant per field of the struct they hold, and those listed
    /// after `no_attr:`, which have no attribute. All fields, of the body and
    /// of the nested structs, expand to destructuring patterns without `..`,
    /// so a missing, extra or misspelled field fails to compile; only the
    /// mapped variants are checked against `$attr::iter()`.
    macro_rules! assert_fields {
        (
            $kind:ident => $attr:ident {
                $($field:ident => $variant:ident),+ $(,)?
                $(; nested: $($nested:ident: $nested_type:ident {
                    $($nested_field:ident => $nested_variant:ident),+ $(,)?
                }),+ $(,)?)?
                $(; no_attr: $($no_attr:ident),+ $(,)?)?
            }
        ) => {{
            let _ = |body: &raw_event::$kind| {
                let raw_event::$kind {
                    $($field: _,)+
                    $($($nested: _,)+)?
                    $($($no_attr: _,)+)?
                } = body;
            };
            $($(
                let _ = |nested: &raw_event::$nested_type| {
                    let raw_event::$nested_type { $($nested_field: _,)+ } = nested;
                };
            )+)?
            assert_same_variants(&[
                $($attr::$variant,)+
                $($($($attr::$nested_variant,)+)+)?
            ]);
        }};
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn new_attr_enums_match_body_fields() {
        assert_fields!(SysmonServiceStateChange => SysmonServiceStateChangeAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            state => State,
            version => Version,
            schema_version => SchemaVersion;
            no_attr: endpoint
        });
        assert_fields!(SysmonConfigChange => SysmonConfigChangeAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            configuration => Configuration,
            configuration_file_hash => ConfigurationFileHash;
            no_attr: endpoint
        });
        assert_fields!(SysmonError => SysmonErrorAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            id => Id,
            description => Description;
            no_attr: endpoint
        });
        assert_fields!(Amsi => AmsiAttr {
            app_name => AppName,
            app_family => AppFamily,
            content_name => ContentName,
            session => Session,
            process_id => ProcessId,
            process_start_time => ProcessStartTime,
            process_image => ProcessImage,
            user_sid => UserSid,
            content_state => ContentState,
            content_text => ContentText,
            content_bytes => ContentBytes,
            original_size => OriginalSize,
            truncated => Truncated,
            content_sha256 => ContentSha256,
            stored_sha256 => StoredSha256,
            suppressed_count => SuppressedCount,
            provider_dropped => ProviderDropped;
            no_attr: endpoint
        });
        assert_fields!(Etw => EtwAttr {
            provider => Provider,
            provider_guid => ProviderGuid,
            event_id => EventId,
            version => Version,
            level => Level,
            opcode => Opcode,
            task => Task,
            keywords => Keywords,
            process_id => ProcessId,
            thread_id => ThreadId,
            process_start_time => ProcessStartTime,
            process_image => ProcessImage,
            properties => Properties;
            no_attr: endpoint
        });
        assert_fields!(MalformedDns => MalformedDnsAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            start_time => StartTime,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            trans_id => TransId,
            flags => Flags,
            question_count => QuestionCount,
            answer_count => AnswerCount,
            authority_count => AuthorityCount,
            additional_count => AdditionalCount,
            query_count => QueryCount,
            resp_count => RespCount,
            query_bytes => QueryBytes,
            resp_bytes => RespBytes,
            query_body => QueryBody,
            resp_body => RespBody;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            }
        });

        assert_fields!(Icmp => IcmpAttr {
            orig_addr => SrcAddr,
            resp_addr => DstAddr,
            proto => Proto,
            start_time => StartTime,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            icmp_type => IcmpType,
            icmp_code => IcmpCode,
            id => Id,
            seq_num => SeqNum,
            data_len => DataLen,
            payload => Payload;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            }
        });

        assert_fields!(ProcessCreate => ProcessCreateAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            file_version => FileVersion,
            description => Description,
            product => Product,
            company => Company,
            original_file_name => OriginalFileName,
            command_line => CommandLine,
            current_directory => CurrentDirectory,
            user => User,
            logon_guid => LogonGuid,
            logon_id => LogonId,
            terminal_session_id => TerminalSessionId,
            integrity_level => IntegrityLevel,
            hashes => Hashes,
            parent_process_guid => ParentProcessGuid,
            parent_process_id => ParentProcessId,
            parent_image => ParentImage,
            parent_command_line => ParentCommandLine,
            parent_user => ParentUser,
            logon_id_full => LogonIdFull;
            no_attr: endpoint
        });

        assert_fields!(FileCreateTime => FileCreateTimeAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_filename => TargetFilename,
            creation_utc_time => CreationUtcTime,
            previous_creation_utc_time => PreviousCreationUtcTime,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(NetworkConnect => NetworkConnectAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            user => User,
            protocol => Protocol,
            initiated => Initiated,
            source_is_ipv6 => SourceIsIpv6,
            source_ip => SourceIp,
            source_hostname => SourceHostname,
            source_port => SourcePort,
            source_port_name => SourcePortName,
            destination_is_ipv6 => DestinationIsIpv6,
            destination_ip => DestinationIp,
            destination_hostname => DestinationHostname,
            destination_port => DestinationPort,
            destination_port_name => DestinationPortName;
            no_attr: endpoint
        });

        assert_fields!(ProcessTerminate => ProcessTerminateAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(DriverLoad => DriverLoadAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            image_loaded => ImageLoaded,
            hashes => Hashes,
            signed => Signed,
            signature => Signature,
            signature_status => SignatureStatus;
            no_attr: endpoint
        });

        assert_fields!(ImageLoad => ImageLoadAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            image_loaded => ImageLoaded,
            file_version => FileVersion,
            description => Description,
            product => Product,
            company => Company,
            original_file_name => OriginalFileName,
            hashes => Hashes,
            signed => Signed,
            signature => Signature,
            signature_status => SignatureStatus,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(CreateRemoteThread => CreateRemoteThreadAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            source_process_guid => SourceProcessGuid,
            source_process_id => SourceProcessId,
            source_image => SourceImage,
            target_process_guid => TargetProcessGuid,
            target_process_id => TargetProcessId,
            target_image => TargetImage,
            new_thread_id => NewThreadId,
            start_address => StartAddress,
            start_module => StartModule,
            start_function => StartFunction,
            source_user => SourceUser,
            target_user => TargetUser;
            no_attr: endpoint
        });

        assert_fields!(RawAccessRead => RawAccessReadAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            device => Device,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(ProcessAccess => ProcessAccessAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            source_process_guid => SourceProcessGuid,
            source_process_id => SourceProcessId,
            source_thread_id => SourceThreadId,
            source_image => SourceImage,
            target_process_guid => TargetProcessGuid,
            target_process_id => TargetProcessId,
            target_image => TargetImage,
            granted_access => GrantedAccess,
            call_trace => CallTrace,
            source_user => SourceUser,
            target_user => TargetUser;
            no_attr: endpoint
        });

        assert_fields!(FileCreate => FileCreateAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_filename => TargetFilename,
            creation_utc_time => CreationUtcTime,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(RegistryObjectAddDel => RegistryObjectAddDelAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            event_type => EventType,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_object => TargetObject,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(RegistryValueSet => RegistryValueSetAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            event_type => EventType,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_object => TargetObject,
            details => Details,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(RegistryKeyRename => RegistryKeyRenameAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            event_type => EventType,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_object => TargetObject,
            new_name => NewName,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(FileCreateStreamHash => FileCreateStreamHashAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            target_filename => TargetFilename,
            creation_utc_time => CreationUtcTime,
            hash => Hash,
            contents => Contents,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(PipeEvent => PipeEventAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            event_type => EventType,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            pipe_name => PipeName,
            image => Image,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(DnsQuery => DnsQueryAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            query_name => QueryName,
            query_status => QueryStatus,
            query_results => QueryResults,
            image => Image,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(FileDelete => FileDeleteAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            user => User,
            image => Image,
            target_filename => TargetFilename,
            hashes => Hashes,
            is_executable => IsExecutable,
            archived => Archived;
            no_attr: endpoint
        });

        assert_fields!(ProcessTamper => ProcessTamperAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            image => Image,
            tamper_type => TamperType,
            user => User;
            no_attr: endpoint
        });

        assert_fields!(FileDeleteDetected => FileDeleteDetectedAttr {
            agent_name => AgentName,
            agent_id => AgentId,
            process_guid => ProcessGuid,
            process_id => ProcessId,
            user => User,
            image => Image,
            target_filename => TargetFilename,
            hashes => Hashes,
            is_executable => IsExecutable;
            no_attr: endpoint
        });

        assert_fields!(Netflow5 => Netflow5Attr {
            src_addr => SrcAddr,
            dst_addr => DstAddr,
            next_hop => NextHop,
            input => Input,
            output => Output,
            d_pkts => DPkts,
            d_octets => DOctets,
            first => First,
            last => Last,
            src_port => SrcPort,
            dst_port => DstPort,
            tcp_flags => TcpFlags,
            prot => Prot,
            tos => Tos,
            src_as => SrcAs,
            dst_as => DstAs,
            src_mask => SrcMask,
            dst_mask => DstMask,
            sequence => Sequence,
            engine_type => EngineType,
            engine_id => EngineId,
            sampling_mode => SamplingMode,
            sampling_rate => SamplingRate,
        });

        assert_fields!(Netflow9 => Netflow9Attr {
            sequence => Sequence,
            source_id => SourceId,
            template_id => TemplateId,
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            contents => Contents,
        });

        assert_fields!(WindowsEventLog => WindowsEventLogAttr {
            channel => Channel,
            provider => Provider,
            event_id => EventId,
            version => Version,
            level => Level,
            task => Task,
            opcode => Opcode,
            keywords => Keywords,
            record_id => RecordId,
            computer => Computer,
            user_sid => UserSid,
            event_data => EventData,
            user_data_xml => UserDataXml;
            no_attr: endpoint
        });

        assert_fields!(Journald => JournaldAttr {
            fields => Fields;
            no_attr: endpoint
        });

        assert_fields!(Auditd => AuditdAttr {
            serial => Serial,
            records => Records;
            no_attr: endpoint
        });

        assert_fields!(Arp => ArpAttr {
            start_time => StartTime,
            op => Op,
            sender_mac => SenderMac,
            sender_ip => SenderIp,
            target_mac => TargetMac,
            target_ip => TargetIp,
            eth_src_mac => EthSrcMac,
            eth_dst_mac => EthDstMac,
            gratuitous => Gratuitous;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            }
        });
    }

    #[test]
    fn macos_attr_enums_match_body_fields() {
        assert_fields!(MacosProcessExec => MacosProcessExecAttr {
            action => Action,
            process_id => ProcessId,
            image => Image,
            signing_id => SigningId,
            team_id => TeamId,
            platform_binary => PlatformBinary,
            user_id => UserId,
            user => User,
            command_line => CommandLine,
            args => Args,
            args_truncated => ArgsTruncated,
            current_directory => CurrentDirectory,
            script_path => ScriptPath,
            tty => Tty,
            cdhash => Cdhash,
            sha256 => Sha256,
            quarantined => Quarantined,
            previous_process_key => PreviousProcessKey,
            parent_process_key => ParentProcessKey,
            parent_process_id => ParentProcessId,
            parent_image => ParentImage,
            parent_command_line => ParentCommandLine,
            responsible_process_key => ResponsibleProcessKey,
            responsible_image => ResponsibleImage;
            no_attr: endpoint
        });
        assert_fields!(MacosProcessExit => MacosProcessExitAttr {
            action => Action,
            process_id => ProcessId,
            image => Image,
            signing_id => SigningId,
            team_id => TeamId,
            platform_binary => PlatformBinary,
            user_id => UserId,
            user => User,
            exit_code => ExitCode,
            signal => Signal;
            no_attr: endpoint
        });
        assert_fields!(MacosFile => MacosFileAttr {
            action => Action,
            process_id => ProcessId,
            image => Image,
            signing_id => SigningId,
            team_id => TeamId,
            platform_binary => PlatformBinary,
            user_id => UserId,
            user => User,
            target_filename => TargetFilename,
            previous_filename => PreviousFilename;
            no_attr: endpoint
        });
        assert_fields!(MacosNetwork => MacosNetworkAttr {
            action => Action,
            flow_id => FlowId,
            process_id => ProcessId,
            image => Image,
            signing_id => SigningId,
            team_id => TeamId,
            platform_binary => PlatformBinary,
            user_id => UserId,
            user => User,
            via_process_id => ViaProcessId,
            via_image => ViaImage,
            protocol => Protocol,
            initiated => Initiated,
            local_ip => LocalIp,
            local_port => LocalPort,
            remote_ip => RemoteIp,
            remote_port => RemotePort,
            remote_hostname => RemoteHostname,
            dns_query => DnsQuery,
            dns_count => DnsCount,
            ended_at => EndedAt,
            bytes_in => BytesIn,
            bytes_out => BytesOut;
            no_attr: endpoint
        });
        assert_fields!(MacosEvent => MacosEventAttr {
            senta_kind => SentaKind,
            event => Event,
            process_id => ProcessId,
            image => Image,
            signing_id => SigningId,
            team_id => TeamId,
            platform_binary => PlatformBinary,
            user_id => UserId,
            user => User,
            submitter_image => SubmitterImage,
            fields => Fields;
            no_attr: endpoint
        });
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn network_attr_enums_match_body_fields() {
        assert_fields!(Conn => ConnAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            conn_state => ConnState,
            service => Service,
            orig_bytes => OrigBytes,
            resp_bytes => RespBytes,
            continued => Continued,
            orig_missed_bytes => OrigMissedBytes,
            resp_missed_bytes => RespMissedBytes;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Tls => TlsAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            server_name => ServerName,
            alpn_protocol => AlpnProtocol,
            ja3 => Ja3,
            version => Version,
            client_cipher_suites => ClientCipherSuites,
            client_extensions => ClientExtensions,
            cipher => Cipher,
            extensions => Extensions,
            ja3s => Ja3s,
            serial => Serial,
            subject_country => SubjectCountry,
            subject_org_name => SubjectOrgName,
            subject_common_name => SubjectCommonName,
            validity_not_before => ValidityNotBefore,
            validity_not_after => ValidityNotAfter,
            subject_alt_name => SubjectAltName,
            issuer_country => IssuerCountry,
            issuer_org_name => IssuerOrgName,
            issuer_org_unit_name => IssuerOrgUnitName,
            issuer_common_name => IssuerCommonName,
            last_alert => LastAlert,
            ja4 => Ja4;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Http => HttpAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            method => Method,
            host => Host,
            uri => Uri,
            referer => Referer,
            version => Version,
            user_agent => UserAgent,
            request_len => RequestLen,
            response_len => ResponseLen,
            status_code => StatusCode,
            status_msg => StatusMsg,
            username => Username,
            password => Password,
            cookie => Cookie,
            content_encoding => ContentEncoding,
            content_type => ContentType,
            cache_control => CacheControl,
            filenames => Filenames,
            mime_types => MimeTypes,
            body => Body,
            state => State,
            file_sha256 => FileSha256,
            omitted_files => OmittedFiles;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time,
                request_header_names,
                accept,
                connection,
                accept_encoding,
                accept_language,
                pragma
        });

        assert_fields!(Ftp => FtpAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            user => User,
            password => Password,
            part => Part;
            nested: commands: FtpCommand {
                command => Command,
                reply_code => ReplyCode,
                reply_msg => ReplyMsg,
                data_passive => DataPassive,
                data_orig_addr => DataOrigAddr,
                data_resp_addr => DataRespAddr,
                data_resp_port => DataRespPort,
                file => File,
                file_size => FileSize,
                file_id => FileId,
                time => CommandTime,
                file_sha256 => FileSha256,
                user => CommandUser,
            },
            origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Smtp => SmtpAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            mailfrom => MailFrom,
            date => Date,
            from => From,
            to => To,
            subject => Subject,
            agent => Agent,
            state => State,
            message_sha256 => MessageSha256;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Ldap => LdapAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            message_id => MessageId,
            version => Version,
            opcode => Opcode,
            result => Result,
            diagnostic_message => DiagnosticMessage,
            object => Object,
            argument => Argument,
            times => Times,
            omitted_operations => OmittedOperations;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Smb => SmbAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            command => Command,
            path => Path,
            service => Service,
            file_name => FileName,
            file_size => FileSize,
            resource_type => ResourceType,
            fid => Fid,
            create_time => CreateTime,
            access_time => AccessTime,
            write_time => WriteTime,
            change_time => ChangeTime,
            dialect => Dialect,
            status => Status,
            session_id => SessionId,
            tree_id => TreeId,
            user => User,
            domain => Domain,
            desired_access => DesiredAccess,
            create_disposition => CreateDisposition,
            create_action => CreateAction,
            read_bytes => ReadBytes,
            write_bytes => WriteBytes,
            new_file_name => NewFileName,
            deleted => Deleted,
            encrypted => Encrypted,
            continued => Continued,
            previous_session_id => PreviousSessionId,
            server_guid => ServerGuid,
            min_write_offset => MinWriteOffset,
            set_file_size => SetFileSize,
            rename_replaces => RenameReplaces,
            create_options => CreateOptions,
            file_attributes => FileAttributes,
            server_flags => ServerFlags;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Mqtt => MqttAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            protocol => Protocol,
            version => Version,
            client_id => ClientId,
            connack_reason => ConnackReason,
            subscribe => Subscribe,
            suback_reason => SubackReason,
            omitted_subscriptions => OmittedSubscriptions;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });

        assert_fields!(Nfs => NfsAttr {
            orig_addr => SrcAddr,
            orig_port => SrcPort,
            resp_addr => DstAddr,
            resp_port => DstPort,
            proto => Proto,
            duration => Duration,
            orig_pkts => OrigPkts,
            resp_pkts => RespPkts,
            orig_l2_bytes => OrigL2Bytes,
            resp_l2_bytes => RespL2Bytes,
            read_files => ReadFiles,
            write_files => WriteFiles,
            part => Part;
            nested: origin: CaptureOrigin {
                input_port => InputPort,
                channel_vlan => ChannelVlan,
                vlan => Vlan,
            };
            no_attr: start_time
        });
    }

    /// `assert_fields!` maps a body field to one attribute, but `request` of
    /// `DceRpc` has two, so its fields are matched here. The patterns have no
    /// `..`, so a missing, extra or misspelled field fails to compile.
    #[test]
    fn dce_rpc_attrs_match_body_fields() {
        let _ = |body: &raw_event::DceRpc| {
            let raw_event::DceRpc {
                orig_addr: _,
                orig_port: _,
                resp_addr: _,
                resp_port: _,
                proto: _,
                start_time: _,
                duration: _,
                orig_pkts: _,
                resp_pkts: _,
                orig_l2_bytes: _,
                resp_l2_bytes: _,
                context: _,
                request: _,
                omitted_contexts: _,
                omitted_requests: _,
                pipe: _,
                session_id: _,
                fid: _,
                server_guid: _,
                origin: _,
            } = body;
        };
        let _ = |context: &raw_event::DceRpcContext| {
            let raw_event::DceRpcContext {
                id: _,
                abstract_syntax: _,
                abstract_major: _,
                abstract_minor: _,
                transfer_syntax: _,
                transfer_major: _,
                transfer_minor: _,
                acceptance: _,
                reason: _,
            } = context;
        };
        assert_same_variants(&[
            DceRpcAttr::SrcAddr,
            DceRpcAttr::SrcPort,
            DceRpcAttr::DstAddr,
            DceRpcAttr::DstPort,
            DceRpcAttr::Proto,
            DceRpcAttr::Duration,
            DceRpcAttr::OrigPkts,
            DceRpcAttr::RespPkts,
            DceRpcAttr::OrigL2Bytes,
            DceRpcAttr::RespL2Bytes,
            // `context`
            DceRpcAttr::ContextId,
            DceRpcAttr::AbstractSyntax,
            DceRpcAttr::AbstractMajor,
            DceRpcAttr::AbstractMinor,
            DceRpcAttr::TransferSyntax,
            DceRpcAttr::TransferMajor,
            DceRpcAttr::TransferMinor,
            DceRpcAttr::Acceptance,
            DceRpcAttr::Reason,
            // `request`
            DceRpcAttr::RequestContextId,
            DceRpcAttr::RequestOpnum,
            // `omitted_contexts` and `omitted_requests`
            DceRpcAttr::OmittedContexts,
            DceRpcAttr::OmittedRequests,
            // `origin`
            DceRpcAttr::InputPort,
            DceRpcAttr::ChannelVlan,
            DceRpcAttr::Vlan,
            DceRpcAttr::Pipe,
            DceRpcAttr::SessionId,
            DceRpcAttr::Fid,
            DceRpcAttr::ServerGuid,
        ]);
    }
}
