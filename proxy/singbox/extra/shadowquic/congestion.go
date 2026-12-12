package shadowquic

import (
	"time"

	"github.com/metacubex/jls-quic-go"
	jcongestion "github.com/metacubex/jls-quic-go/congestion"
	jmonotime "github.com/metacubex/jls-quic-go/monotime"
	scongestion "github.com/sagernet/quic-go/congestion"
	smonotime "github.com/sagernet/quic-go/monotime"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
)

func SetCongestionController(quicConn *quic.Conn, cc string, timeFunc func() time.Time) {
	initialPacketSize := scongestion.ByteCount(quicConn.Config().InitialPacketSize)
	if initialPacketSize == 0 {
		initialPacketSize = 1280
	}
	switch cc {
	case "cubic":
		quicConn.SetCongestionControl(newCongestionAdapter(
			congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, false),
		))
	case "new_reno":
		quicConn.SetCongestionControl(newCongestionAdapter(
			congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, true),
		))
	case "bbr":
		quicConn.SetCongestionControl(newCongestionAdapter(
			congestion_meta2.NewBbrSenderWithProfile(initialPacketSize, congestion_meta2.ProfileStandard),
		))
	}
}

func newCongestionAdapter(cc scongestion.CongestionControl) jcongestion.CongestionControl {
	adapter := &congestionAdapter{
		cc:     cc,
		offset: int64(smonotime.Now()) - int64(jmonotime.Now()),
	}
	adapter.ex, _ = cc.(scongestion.CongestionControlEx)
	return adapter
}

type congestionAdapter struct {
	cc     scongestion.CongestionControl
	ex     scongestion.CongestionControlEx
	offset int64
}

func (a *congestionAdapter) toSing(t jmonotime.Time) smonotime.Time {
	if t == 0 {
		return 0
	}
	return smonotime.Time(int64(t) + a.offset)
}

func (a *congestionAdapter) toJLS(t smonotime.Time) jmonotime.Time {
	if t == 0 {
		return 0
	}
	return jmonotime.Time(int64(t) - a.offset)
}

func (a *congestionAdapter) SetRTTStatsProvider(provider jcongestion.RTTStatsProvider) {
	a.cc.SetRTTStatsProvider(provider)
}

func (a *congestionAdapter) TimeUntilSend(bytesInFlight jcongestion.ByteCount) jmonotime.Time {
	return a.toJLS(a.cc.TimeUntilSend(scongestion.ByteCount(bytesInFlight)))
}

func (a *congestionAdapter) HasPacingBudget(now jmonotime.Time) bool {
	return a.cc.HasPacingBudget(a.toSing(now))
}

func (a *congestionAdapter) OnPacketSent(sentTime jmonotime.Time, bytesInFlight jcongestion.ByteCount, packetNumber jcongestion.PacketNumber, bytes jcongestion.ByteCount, isRetransmittable bool) {
	a.cc.OnPacketSent(a.toSing(sentTime), scongestion.ByteCount(bytesInFlight), scongestion.PacketNumber(packetNumber), scongestion.ByteCount(bytes), isRetransmittable)
}

func (a *congestionAdapter) CanSend(bytesInFlight jcongestion.ByteCount) bool {
	return a.cc.CanSend(scongestion.ByteCount(bytesInFlight))
}

func (a *congestionAdapter) MaybeExitSlowStart() {
	a.cc.MaybeExitSlowStart()
}

func (a *congestionAdapter) OnPacketAcked(number jcongestion.PacketNumber, ackedBytes jcongestion.ByteCount, priorInFlight jcongestion.ByteCount, eventTime jmonotime.Time) {
	a.cc.OnPacketAcked(scongestion.PacketNumber(number), scongestion.ByteCount(ackedBytes), scongestion.ByteCount(priorInFlight), a.toSing(eventTime))
}

func (a *congestionAdapter) OnCongestionEvent(number jcongestion.PacketNumber, lostBytes jcongestion.ByteCount, priorInFlight jcongestion.ByteCount) {
	a.cc.OnCongestionEvent(scongestion.PacketNumber(number), scongestion.ByteCount(lostBytes), scongestion.ByteCount(priorInFlight))
}

func (a *congestionAdapter) OnRetransmissionTimeout(packetsRetransmitted bool) {
	a.cc.OnRetransmissionTimeout(packetsRetransmitted)
}

func (a *congestionAdapter) SetMaxDatagramSize(size jcongestion.ByteCount) {
	a.cc.SetMaxDatagramSize(scongestion.ByteCount(size))
}

func (a *congestionAdapter) InSlowStart() bool {
	return a.cc.InSlowStart()
}

func (a *congestionAdapter) InRecovery() bool {
	return a.cc.InRecovery()
}

func (a *congestionAdapter) GetCongestionWindow() jcongestion.ByteCount {
	return jcongestion.ByteCount(a.cc.GetCongestionWindow())
}

func (a *congestionAdapter) OnCongestionEventEx(priorInFlight jcongestion.ByteCount, eventTime jmonotime.Time, ackedPackets []jcongestion.AckedPacketInfo, lostPackets []jcongestion.LostPacketInfo) {
	if a.ex == nil {
		return
	}
	var acked []scongestion.AckedPacketInfo
	if len(ackedPackets) > 0 {
		acked = make([]scongestion.AckedPacketInfo, len(ackedPackets))
		for i, packet := range ackedPackets {
			acked[i] = scongestion.AckedPacketInfo{
				PacketNumber: scongestion.PacketNumber(packet.PacketNumber),
				BytesAcked:   scongestion.ByteCount(packet.BytesAcked),
				ReceivedTime: a.toSing(packet.ReceivedTime),
			}
		}
	}
	var lost []scongestion.LostPacketInfo
	if len(lostPackets) > 0 {
		lost = make([]scongestion.LostPacketInfo, len(lostPackets))
		for i, packet := range lostPackets {
			lost[i] = scongestion.LostPacketInfo{
				PacketNumber: scongestion.PacketNumber(packet.PacketNumber),
				BytesLost:    scongestion.ByteCount(packet.BytesLost),
			}
		}
	}
	a.ex.OnCongestionEventEx(scongestion.ByteCount(priorInFlight), a.toSing(eventTime), acked, lost)
	var leastUnacked scongestion.PacketNumber
	if len(acked) > 0 {
		leastUnacked = acked[len(acked)-1].PacketNumber - 2
	} else if len(lost) > 0 {
		leastUnacked = lost[len(lost)-1].PacketNumber + 1
	} else {
		return
	}
	a.ex.OnPacketsLost(leastUnacked)
}
