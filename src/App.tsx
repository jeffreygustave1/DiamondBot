import { useEffect, useRef, useState, type FormEvent } from 'react';
import { authClient } from './lib/auth-client';
import { AuthDialog } from './components/AuthDialog';
import { OAuthConsentPage } from './components/OAuthConsentPage';
import { SitesDashboard } from './components/SitesDashboard';
import './auth.css';

type Section = 'Overview' | 'Communities' | 'Messages' | 'Music' | 'Voice rooms' | 'Video rooms' | 'Watch parties' | 'Events' | 'Websites';

type Community = { id: string; name: string; slug: string; description: string; owner_id: string; role: string; created_at?: string };
type Channel = { id: string; community_id: string; name: string; description: string; channel_type: string; position: number };
type Message = { id: string; channel_id: string; author_id: string; author_name: string; author_image?: string | null; body: string; created_at: string };
type CommunityMember = { user_id: string; role: 'owner' | 'admin' | 'moderator' | 'member'; joined_at: string; name: string; image?: string | null };
type CommunityInvite = { id: string; token: string; created_by: string; expires_at: string; created_at: string };
type MusicTrack = { id: string; title: string; artist: string; audio_url: string; created_at: string };
type MusicPlaylist = { id: string; name: string; created_at: string };
type MusicRoom = { id: string; code: string; owner_user_id: string; current_track_id: string; playback_position_seconds: number; is_playing: boolean; updated_at: string; track: MusicTrack; participants: { user_id: string; name: string; image?: string | null }[] };
type VoiceParticipant = { user_id: string; name: string; image?: string | null };
type VoiceSignal = { id: number; sender_user_id: string; signal_type: 'offer' | 'answer' | 'ice'; payload: RTCSessionDescriptionInit | RTCIceCandidateInit };
type WatchParty = { id: string; code: string; owner_user_id: string; title: string; video_url: string; playback_position_seconds: number; is_playing: boolean; updated_at: string; participants: { user_id: string; name: string; image?: string | null }[] };

const sections: { label: Section; icon: string; detail: string }[] = [
  { label: 'Overview', icon: '⌂', detail: 'Your community, all in one place.' },
  { label: 'Communities', icon: '◇', detail: 'Find and manage your communities.' },
  { label: 'Messages', icon: '▤', detail: 'Conversations and channel discussions.' },
  { label: 'Music', icon: '♫', detail: 'Listen together and manage shared queues.' },
  { label: 'Voice rooms', icon: '◉', detail: 'Talk live with your community.' },
  { label: 'Video rooms', icon: '▣', detail: 'See your people face to face.' },
  { label: 'Watch parties', icon: '▷', detail: 'Gather around supported video sources.' },
  { label: 'Events', icon: '▦', detail: 'Plan community events and movie nights.' },
  { label: 'Websites', icon: '◇', detail: 'Connect and manage your website installations.' },
];

type AppearanceMode = 'dark' | 'light' | 'auto';
type AppearanceService = { get: () => AppearanceMode; set: (value: AppearanceMode) => boolean };
const appearanceService = () => (window as Window & { DiamondAppearance?: AppearanceService }).DiamondAppearance;
function AppearanceSelect() {
  const [mode, setMode] = useState<AppearanceMode>(() => appearanceService()?.get() ?? 'dark');
  useEffect(() => {
    const update = () => setMode(appearanceService()?.get() ?? 'dark');
    window.addEventListener('diamondappearancechange', update);
    update();
    return () => window.removeEventListener('diamondappearancechange', update);
  }, []);
  return <label className="appearance-field">Appearance<select aria-label="Appearance" value={mode} onChange={event => { const value = event.currentTarget.value as AppearanceMode; if (appearanceService()?.set(value)) setMode(value); }}><option value="dark">Dark</option><option value="light">White</option><option value="auto">Automatic</option></select></label>;
}

function App() {
  const [active, setActive] = useState<Section>('Overview');
  const [authOpen, setAuthOpen] = useState(() => window.location.pathname === '/sign-in');
  const [communities, setCommunities] = useState<Community[]>([]);
  const [communitiesLoading, setCommunitiesLoading] = useState(false);
  const [communityName, setCommunityName] = useState('');
  const [communityDescription, setCommunityDescription] = useState('');
  const [communityError, setCommunityError] = useState('');
  const [communitySaving, setCommunitySaving] = useState(false);
  const [selectedCommunityId, setSelectedCommunityId] = useState<string | null>(null);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [selectedChannelId, setSelectedChannelId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [messageDraft, setMessageDraft] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState('');
  const [messageSending, setMessageSending] = useState(false);
  const [inviteUrl, setInviteUrl] = useState('');
  const [inviteError, setInviteError] = useState('');
  const [inviteToken, setInviteToken] = useState<string | null>(() => window.location.pathname.match(/^\/invite\/([A-Za-z0-9-]+)\/?$/)?.[1] ?? null);
  const [inviteDetails, setInviteDetails] = useState<{ community_name: string; description: string } | null>(null);
  const [inviteLoading, setInviteLoading] = useState(false);
  const [inviteJoining, setInviteJoining] = useState(false);
  const [members, setMembers] = useState<CommunityMember[]>([]);
  const [communityInvites, setCommunityInvites] = useState<CommunityInvite[]>([]);
  const [managementError, setManagementError] = useState('');
  const [managementLoading, setManagementLoading] = useState(false);
  const [managementAction, setManagementAction] = useState('');
  const [musicTracks, setMusicTracks] = useState<MusicTrack[]>([]);
  const [musicPlaylists, setMusicPlaylists] = useState<MusicPlaylist[]>([]);
  const [musicQueue, setMusicQueue] = useState<MusicTrack[]>([]);
  const [currentTrack, setCurrentTrack] = useState<MusicTrack | null>(null);
  const [musicLoading, setMusicLoading] = useState(false);
  const [musicError, setMusicError] = useState('');
  const [trackTitle, setTrackTitle] = useState('');
  const [trackArtist, setTrackArtist] = useState('');
  const [trackUrl, setTrackUrl] = useState('');
  const [playlistName, setPlaylistName] = useState('');
  const [selectedPlaylistId, setSelectedPlaylistId] = useState<string | null>(null);
  const [playlistTracks, setPlaylistTracks] = useState<MusicTrack[]>([]);
  const [musicSaving, setMusicSaving] = useState(false);
  const [musicRoom, setMusicRoom] = useState<MusicRoom | null>(null);
  const [musicRoomCode, setMusicRoomCode] = useState<string | null>(() => new URLSearchParams(window.location.search).get('listen')?.toUpperCase() || null);
  const [roomCodeInput, setRoomCodeInput] = useState('');
  const [roomError, setRoomError] = useState('');
  const [roomLoading, setRoomLoading] = useState(false);
  const [listeningEnabled, setListeningEnabled] = useState(false);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const lastRoomSyncAt = useRef(0);
  const [watchRoomCode, setWatchRoomCode] = useState<string | null>(() => new URLSearchParams(window.location.search).get('watch')?.toUpperCase() || null);
  const [watchRoom, setWatchRoom] = useState<WatchParty | null>(null);
  const [watchTitle, setWatchTitle] = useState('Movie night');
  const [watchVideoUrl, setWatchVideoUrl] = useState('');
  const [watchJoinCode, setWatchJoinCode] = useState('');
  const [watchError, setWatchError] = useState('');
  const [watchLoading, setWatchLoading] = useState(false);
  const [watchPlaybackEnabled, setWatchPlaybackEnabled] = useState(false);
  const watchVideoRef = useRef<HTMLVideoElement | null>(null);
  const lastWatchSyncAt = useRef(0);
  const [voiceRoomCode, setVoiceRoomCode] = useState<string | null>(null);
  const [voiceRoomType, setVoiceRoomType] = useState<'voice' | 'video'>('voice');
  const [remoteVideoStreams, setRemoteVideoStreams] = useState<Record<string, MediaStream>>({});
  const [voiceRoomInput, setVoiceRoomInput] = useState(() => new URLSearchParams(window.location.search).get('voice')?.toUpperCase() || '');
  const [voiceParticipants, setVoiceParticipants] = useState<VoiceParticipant[]>([]);
  const [voiceMuted, setVoiceMuted] = useState(false);
  const [cameraOff, setCameraOff] = useState(false);
  const [voiceConnecting, setVoiceConnecting] = useState(false);
  const [voiceError, setVoiceError] = useState('');
  const [voiceStatus, setVoiceStatus] = useState('');
  const voiceStreamRef = useRef<MediaStream | null>(null);
  const voicePeersRef = useRef<Map<string, RTCPeerConnection>>(new Map());
  const voiceAudioRef = useRef<Map<string, HTMLAudioElement>>(new Map());
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const voiceSignalCursor = useRef(0);
  const pendingVoiceIce = useRef<Map<string, RTCIceCandidateInit[]>>(new Map());
  const { data: sessionData, isPending: sessionPending } = authClient.useSession();
  const user = sessionData?.user;
  const current = sections.find((item) => item.label === active)!;

  useEffect(() => {
    if (!inviteToken) { setInviteDetails(null); return; }
    let cancelled = false;
    setInviteLoading(true); setInviteError('');
    fetch(`/api/invites/${encodeURIComponent(inviteToken)}`)
      .then(async (response) => {
        if (!response.ok) throw new Error('This invitation is invalid or has expired.');
        return response.json() as Promise<{ invite: { community_name: string; description: string } }>;
      })
      .then((data) => { if (!cancelled) setInviteDetails(data.invite); })
      .catch((error: unknown) => { if (!cancelled) setInviteError(error instanceof Error ? error.message : 'Could not load invitation.'); })
      .finally(() => { if (!cancelled) setInviteLoading(false); });
    return () => { cancelled = true; };
  }, [inviteToken]);

  useEffect(() => {
    if (active !== 'Communities' || !user) return;
    let cancelled = false;
    setCommunitiesLoading(true);
    fetch('/api/communities', { credentials: 'include' })
      .then(async (response) => {
        if (!response.ok) throw new Error(response.status === 401 ? 'Please sign in to manage communities.' : 'Could not load communities.');
        return response.json() as Promise<{ communities: Community[] }>;
      })
      .then((data) => { if (!cancelled) setCommunities(data.communities); })
      .catch((error: unknown) => { if (!cancelled) setCommunityError(error instanceof Error ? error.message : 'Could not load communities.'); })
      .finally(() => { if (!cancelled) setCommunitiesLoading(false); });
    return () => { cancelled = true; };
  }, [active, user?.id]);

  useEffect(() => {
    if (active !== 'Music' || !user) return;
    let cancelled = false;
    setMusicLoading(true); setMusicError('');
    Promise.all([
      fetch('/api/music/tracks', { credentials: 'include' }).then(async (response) => {
        if (!response.ok) throw new Error('Could not load your music library.');
        return response.json() as Promise<{ tracks: MusicTrack[] }>;
      }),
      fetch('/api/music/playlists', { credentials: 'include' }).then(async (response) => {
        if (!response.ok) throw new Error('Could not load your playlists.');
        return response.json() as Promise<{ playlists: MusicPlaylist[] }>;
      }),
    ]).then(([trackData, playlistData]) => {
      if (!cancelled) { setMusicTracks(trackData.tracks); setMusicPlaylists(playlistData.playlists); }
    }).catch((error: unknown) => {
      if (!cancelled) setMusicError(error instanceof Error ? error.message : 'Could not load music.');
    }).finally(() => { if (!cancelled) setMusicLoading(false); });
    return () => { cancelled = true; };
  }, [active, user?.id]);

  useEffect(() => {
    if (!musicRoomCode || !user) return;
    let cancelled = false;
    let inFlight = false;
    setRoomLoading(true); setRoomError('');
    const refreshRoom = async (join = false) => {
      if (inFlight) return;
      inFlight = true;
      try {
        if (join) {
          const joined = await fetch(`/api/music/rooms/${encodeURIComponent(musicRoomCode)}/join`, { method: 'POST', credentials: 'include' });
          if (!joined.ok) throw new Error(joined.status === 404 ? 'That listening room does not exist.' : 'Could not join this listening room.');
        }
        const response = await fetch(`/api/music/rooms/${encodeURIComponent(musicRoomCode)}`, { credentials: 'include', cache: 'no-store' });
        const data = await response.json() as { room?: Omit<MusicRoom, 'track' | 'participants'>; track?: MusicTrack; participants?: MusicRoom['participants']; error?: string };
        if (!response.ok || !data.room || !data.track) throw new Error(data.error === 'ROOM_ACCESS_REQUIRED' ? 'Join the room before listening.' : 'Could not load this listening room.');
        if (!cancelled) {
          const room = { ...data.room, track: data.track, participants: data.participants || [] } as MusicRoom;
          setMusicRoom(room); setCurrentTrack(data.track); setRoomError('');
          if (window.location.search !== `?listen=${encodeURIComponent(musicRoomCode)}`) {
            const next = new URL(window.location.href); next.searchParams.set('listen', musicRoomCode); window.history.replaceState({}, '', next);
          }
        }
      } catch (error) {
        if (!cancelled) setRoomError(error instanceof Error ? error.message : 'Could not connect to listening room.');
      } finally { inFlight = false; if (!cancelled) setRoomLoading(false); }
    };
    void refreshRoom(true);
    const interval = window.setInterval(() => void refreshRoom(false), 2500);
    return () => { cancelled = true; window.clearInterval(interval); };
  }, [musicRoomCode, user?.id]);

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio || !musicRoom || musicRoom.owner_user_id === user?.id) return;
    const serverPosition = musicRoom.playback_position_seconds + (musicRoom.is_playing ? Math.max(0, (Date.now() - Date.parse(musicRoom.updated_at)) / 1000) : 0);
    if (Number.isFinite(serverPosition) && Math.abs(audio.currentTime - serverPosition) > 2.5) {
      try { audio.currentTime = serverPosition; } catch { /* wait for media metadata */ }
    }
    if (listeningEnabled && musicRoom.is_playing && audio.paused) void audio.play().catch(() => setListeningEnabled(false));
    if (listeningEnabled && !musicRoom.is_playing && !audio.paused) audio.pause();
  }, [musicRoom, listeningEnabled, user?.id]);


  useEffect(() => {
    if (!watchRoomCode || !user) return;
    let cancelled = false;
    let inFlight = false;
    setWatchLoading(true); setWatchError('');
    const refresh = async (join = false) => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        if (join) {
          const joined = await fetch(`/api/watch/parties/${encodeURIComponent(watchRoomCode)}/join`, { method: 'POST', credentials: 'include' });
          if (!joined.ok) throw new Error(joined.status === 404 ? 'That watch party does not exist.' : 'Could not join this watch party.');
        }
        const response = await fetch(`/api/watch/parties/${encodeURIComponent(watchRoomCode)}`, { credentials: 'include', cache: 'no-store' });
        const data = await response.json() as { room?: WatchParty; error?: string };
        if (!response.ok || !data.room) throw new Error(data.error === 'ROOM_ACCESS_REQUIRED' ? 'Join the watch party first.' : 'Could not load this watch party.');
        if (!cancelled) {
          setWatchRoom(data.room); setWatchError('');
          const next = new URL(window.location.href); next.searchParams.set('watch', watchRoomCode); window.history.replaceState({}, '', next);
        }
      } catch (error) {
        if (!cancelled) setWatchError(error instanceof Error ? error.message : 'Could not connect to watch party.');
      } finally { inFlight = false; if (!cancelled) setWatchLoading(false); }
    };
    void refresh(true);
    const interval = window.setInterval(() => void refresh(false), 2200);
    return () => { cancelled = true; window.clearInterval(interval); };
  }, [watchRoomCode, user?.id]);

  useEffect(() => {
    const video = watchVideoRef.current;
    if (!video || !watchRoom || watchRoom.owner_user_id === user?.id) return;
    const target = watchRoom.playback_position_seconds + (watchRoom.is_playing ? Math.max(0, (Date.now() - Date.parse(watchRoom.updated_at)) / 1000) : 0);
    if (Number.isFinite(target) && Math.abs(video.currentTime - target) > 2) {
      try { video.currentTime = target; } catch { /* wait for media metadata */ }
    }
    if (watchPlaybackEnabled && watchRoom.is_playing && video.paused) void video.play().catch(() => setWatchPlaybackEnabled(false));
    if (watchPlaybackEnabled && !watchRoom.is_playing && !video.paused) video.pause();
  }, [watchRoom, watchPlaybackEnabled, user?.id]);

  useEffect(() => {
    if (!selectedPlaylistId || !user) { setPlaylistTracks([]); return; }
    let cancelled = false;
    fetch(`/api/music/playlists/${encodeURIComponent(selectedPlaylistId)}/tracks`, { credentials: 'include' })
      .then(async (response) => {
        if (!response.ok) throw new Error('Could not load playlist.');
        return response.json() as Promise<{ tracks: MusicTrack[] }>;
      })
      .then((data) => { if (!cancelled) setPlaylistTracks(data.tracks); })
      .catch((error: unknown) => { if (!cancelled) setMusicError(error instanceof Error ? error.message : 'Could not load playlist.'); });
    return () => { cancelled = true; };
  }, [selectedPlaylistId, user?.id]);

  useEffect(() => {
    if (!user || !selectedCommunityId) { setMembers([]); setCommunityInvites([]); return; }
    let cancelled = false;
    setManagementLoading(true); setManagementError('');
    const load = async () => {
      try {
        const [memberResponse, inviteResponse] = await Promise.all([
          fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/members`, { credentials: 'include' }),
          fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/invites`, { credentials: 'include' }),
        ]);
        const memberData = await memberResponse.json() as { members?: CommunityMember[]; error?: string };
        if (!memberResponse.ok || !memberData.members) throw new Error(memberData.error === 'FORBIDDEN' ? 'You do not have permission to view community management.' : 'Could not load members.');
        if (!cancelled) setMembers(memberData.members);
        if (inviteResponse.ok) {
          const inviteData = await inviteResponse.json() as { invites?: CommunityInvite[] };
          if (!cancelled) setCommunityInvites(inviteData.invites || []);
        } else if (!cancelled) setCommunityInvites([]);
      } catch (error) {
        if (!cancelled) setManagementError(error instanceof Error ? error.message : 'Could not load community management.');
      } finally { if (!cancelled) setManagementLoading(false); }
    };
    void load();
    return () => { cancelled = true; };
  }, [selectedCommunityId, user?.id]);

  useEffect(() => {
    if (!user || !selectedCommunityId) { setChannels([]); setSelectedChannelId(null); return; }
    let cancelled = false;
    setChatLoading(true); setChatError('');
    fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/channels`, { credentials: 'include' })
      .then(async (response) => { if (!response.ok) throw new Error('Could not load channels.'); return response.json() as Promise<{ channels: Channel[] }>; })
      .then((data) => { if (!cancelled) { setChannels(data.channels); setSelectedChannelId(data.channels[0]?.id ?? null); } })
      .catch((error: unknown) => { if (!cancelled) setChatError(error instanceof Error ? error.message : 'Could not load channels.'); })
      .finally(() => { if (!cancelled) setChatLoading(false); });
    return () => { cancelled = true; };
  }, [selectedCommunityId, user?.id]);

  useEffect(() => {
    if (!selectedChannelId || !user) { setMessages([]); return; }
    let cancelled = false;
    setChatLoading(true); setChatError('');
    fetch(`/api/channels/${encodeURIComponent(selectedChannelId)}/messages`, { credentials: 'include' })
      .then(async (response) => { if (!response.ok) throw new Error('Could not load messages.'); return response.json() as Promise<{ messages: Message[] }>; })
      .then((data) => { if (!cancelled) setMessages(data.messages); })
      .catch((error: unknown) => { if (!cancelled) setChatError(error instanceof Error ? error.message : 'Could not load messages.'); })
      .finally(() => { if (!cancelled) setChatLoading(false); });
    return () => { cancelled = true; };
  }, [selectedChannelId, user?.id]);

  // Keep an open channel in sync with other members without requiring a paid realtime service.
  useEffect(() => {
    if (!selectedChannelId || !user) return;
    let cancelled = false;
    let inFlight = false;
    const refreshMessages = async () => {
      if (cancelled || inFlight || document.visibilityState === 'hidden') return;
      inFlight = true;
      try {
        const response = await fetch(`/api/channels/${encodeURIComponent(selectedChannelId)}/messages`, { credentials: 'include' });
        if (!response.ok) throw new Error('Message refresh failed.');
        const data = await response.json() as { messages: Message[] };
        if (!cancelled) setMessages(data.messages);
      } catch {
        // Keep the last successful conversation visible during a temporary connection issue.
      } finally {
        inFlight = false;
      }
    };
    const interval = window.setInterval(() => { void refreshMessages(); }, 4000);
    return () => { cancelled = true; window.clearInterval(interval); };
  }, [selectedChannelId, user?.id]);

  async function createListeningRoom(track: MusicTrack) {
    setRoomError('');
    try {
      const response = await fetch('/api/music/rooms', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ track_id: track.id }) });
      const data = await response.json() as { room?: { code: string }; error?: string };
      if (!response.ok || !data.room) throw new Error('Could not create listening room.');
      setMusicRoomCode(data.room.code); setMusicRoom(null); setListeningEnabled(false);
    } catch (error) { setRoomError(error instanceof Error ? error.message : 'Could not create listening room.'); }
  }

  async function joinListeningRoom(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = roomCodeInput.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (code.length !== 12) { setRoomError('Enter the 12-character room code.'); return; }
    setRoomError(''); setMusicRoomCode(code); setMusicRoom(null); setListeningEnabled(false);
  }

  async function updateRoomPlayback(isPlaying: boolean, positionSeconds?: number) {
    if (!musicRoom || musicRoom.owner_user_id !== user?.id) return;
    const position = positionSeconds ?? audioRef.current?.currentTime ?? musicRoom.playback_position_seconds;
    const response = await fetch(`/api/music/rooms/${encodeURIComponent(musicRoom.code)}/state`, {
      method: 'PATCH', credentials: 'include', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ is_playing: isPlaying, position_seconds: position }),
    });
    if (!response.ok) setRoomError('Only the room host can control shared playback.');
  }

  function leaveListeningRoom() {
    setMusicRoomCode(null); setMusicRoom(null); setListeningEnabled(false);
    const next = new URL(window.location.href); next.searchParams.delete('listen'); window.history.replaceState({}, '', next);
  }


  async function createWatchParty(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setWatchError(''); setWatchLoading(true);
    try {
      const response = await fetch('/api/watch/parties', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: watchTitle, video_url: watchVideoUrl }) });
      const data = await response.json() as { room?: { code: string }; error?: string; message?: string };
      if (!response.ok || !data.room) throw new Error(data.message || 'Use a direct HTTPS MP4, WebM, or Ogg video URL.');
      setWatchRoomCode(data.room.code); setWatchRoom(null); setWatchPlaybackEnabled(false);
    } catch (error) { setWatchError(error instanceof Error ? error.message : 'Could not create watch party.'); }
    finally { setWatchLoading(false); }
  }

  function joinWatchParty(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = watchJoinCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (code.length !== 10) { setWatchError('Enter the 10-character watch party code.'); return; }
    setWatchError(''); setWatchRoom(null); setWatchPlaybackEnabled(false); setWatchRoomCode(code);
  }

  async function updateWatchPlayback(isPlaying: boolean, positionSeconds?: number) {
    if (!watchRoom || watchRoom.owner_user_id !== user?.id) return;
    const position = positionSeconds ?? watchVideoRef.current?.currentTime ?? watchRoom.playback_position_seconds;
    const response = await fetch(`/api/watch/parties/${encodeURIComponent(watchRoom.code)}/state`, { method: 'PATCH', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ is_playing: isPlaying, position_seconds: position }) });
    if (!response.ok) setWatchError('Only the host can control shared playback.');
  }

  async function leaveWatchParty() {
    if (watchRoomCode) await fetch(`/api/watch/parties/${encodeURIComponent(watchRoomCode)}/leave`, { method: 'POST', credentials: 'include' }).catch(() => undefined);
    setWatchRoomCode(null); setWatchRoom(null); setWatchPlaybackEnabled(false);
    const next = new URL(window.location.href); next.searchParams.delete('watch'); window.history.replaceState({}, '', next);
  }

  async function sendVoiceSignal(code: string, toUserId: string, type: VoiceSignal['signal_type'], payload: unknown) {
    const response = await fetch(`/api/voice/rooms/${encodeURIComponent(code)}/signals`, {
      method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ to_user_id: toUserId, type, payload }),
    });
    if (!response.ok) throw new Error('Could not send voice connection signal.');
  }

  function closeVoicePeer(userId: string) {
    const peer = voicePeersRef.current.get(userId);
    if (peer) { peer.ontrack = null; peer.onicecandidate = null; peer.close(); }
    voicePeersRef.current.delete(userId);
    const audio = voiceAudioRef.current.get(userId);
    if (audio) { audio.pause(); audio.srcObject = null; audio.remove(); }
    voiceAudioRef.current.delete(userId);
    setRemoteVideoStreams((current) => { const next = { ...current }; delete next[userId]; return next; });
  }

  async function connectVoicePeer(code: string, participant: VoiceParticipant, initiate: boolean) {
    if (!user || participant.user_id === user.id || voicePeersRef.current.has(participant.user_id)) return;
    const peer = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    voicePeersRef.current.set(participant.user_id, peer);
    voiceStreamRef.current?.getTracks().forEach((track) => peer.addTrack(track, voiceStreamRef.current!));
    peer.onicecandidate = (event) => {
      if (event.candidate) void sendVoiceSignal(code, participant.user_id, 'ice', event.candidate.toJSON()).catch((error) => setVoiceError(error instanceof Error ? error.message : 'Voice signal failed.'));
    };
    peer.ontrack = (event) => {
      const stream = event.streams[0] || new MediaStream([event.track]);
      if (event.track.kind === 'video') setRemoteVideoStreams((current) => ({ ...current, [participant.user_id]: stream }));
      let audio = voiceAudioRef.current.get(participant.user_id);
      if (!audio) {
        audio = new Audio();
        audio.autoplay = true;
        audio.setAttribute('playsinline', 'true');
        voiceAudioRef.current.set(participant.user_id, audio);
      }
      audio.srcObject = stream;
      void audio.play().catch(() => setVoiceStatus('Tap the page once to allow incoming audio.'));
    };
    peer.onconnectionstatechange = () => {
      if (peer.connectionState === 'failed' || peer.connectionState === 'closed') closeVoicePeer(participant.user_id);
    };
    if (initiate) {
      const offer = await peer.createOffer();
      await peer.setLocalDescription(offer);
      await sendVoiceSignal(code, participant.user_id, 'offer', peer.localDescription);
    }
  }

  async function startVoiceRoom() {
    if (!user) { setAuthOpen(true); return; }
    setVoiceError(''); setVoiceStatus('Requesting microphone access…'); setVoiceConnecting(true);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: false });
      const response = await fetch('/api/voice/rooms', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ room_type: 'voice' }) });
      const data = await response.json() as { room?: { code: string } };
      if (!response.ok || !data.room) throw new Error('Could not create a voice room.');
      voiceStreamRef.current = stream; setVoiceRoomType('voice');
      setVoiceMuted(false); setVoiceRoomCode(data.room.code); setVoiceStatus('Microphone connected'); setVoiceConnecting(false);
    } catch (error) {
      voiceStreamRef.current?.getTracks().forEach((track) => track.stop()); voiceStreamRef.current = null;
      setVoiceError(error instanceof Error ? error.message : 'Could not start microphone.');
      setVoiceStatus(''); setVoiceConnecting(false);
    }
  }

  async function joinVoiceRoom(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user) { setAuthOpen(true); return; }
    const code = voiceRoomInput.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (code.length !== 8) { setVoiceError('Enter the 8-character room code.'); return; }
    setVoiceError(''); setVoiceConnecting(true);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: false });
      const response = await fetch(`/api/voice/rooms/${encodeURIComponent(code)}/join`, { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ room_type: 'voice' }) });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error === 'ROOM_FULL' ? 'This room has reached its 6-person limit.' : 'Could not join that voice room.');
      voiceStreamRef.current = stream; setVoiceRoomType('voice'); setVoiceMuted(false); setVoiceRoomCode(code); setVoiceStatus('Microphone connected'); setVoiceConnecting(false);
    } catch (error) {
      voiceStreamRef.current?.getTracks().forEach((track) => track.stop()); voiceStreamRef.current = null;
      setVoiceError(error instanceof Error ? error.message : 'Could not join voice room.'); setVoiceConnecting(false);
    }
  }


  async function startVideoRoom() {
    if (!user) { setAuthOpen(true); return; }
    if (!navigator.mediaDevices?.getUserMedia) { setVoiceError('Camera and microphone access is not available in this browser.'); return; }
    setVoiceError(''); setVoiceStatus('Requesting camera and microphone access…'); setVoiceConnecting(true);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } } });
      const response = await fetch('/api/voice/rooms', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ room_type: 'video' }) });
      const data = await response.json() as { room?: { code: string } };
      if (!response.ok || !data.room) throw new Error('Could not create a video room.');
      voiceStreamRef.current = stream; setVoiceRoomType('video'); setVoiceMuted(false); setCameraOff(false); setVoiceRoomCode(data.room.code); setVoiceStatus('Camera and microphone connected');
    } catch (error) {
      voiceStreamRef.current?.getTracks().forEach((track) => track.stop()); voiceStreamRef.current = null;
      setVoiceError(error instanceof Error ? error.message : 'Could not start the video room.'); setVoiceStatus('');
    } finally { setVoiceConnecting(false); }
  }

  async function joinVideoRoom(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user) { setAuthOpen(true); return; }
    const code = voiceRoomInput.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (code.length !== 8) { setVoiceError('Enter the 8-character video room code.'); return; }
    if (!navigator.mediaDevices?.getUserMedia) { setVoiceError('Camera and microphone access is not available in this browser.'); return; }
    setVoiceError(''); setVoiceConnecting(true); setVoiceStatus('Requesting camera and microphone access…');
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } } });
      const response = await fetch(`/api/voice/rooms/${encodeURIComponent(code)}/join`, { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ room_type: 'video' }) });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error === 'ROOM_FULL' ? 'This room has reached its 6-person limit.' : data.error === 'ROOM_TYPE_MISMATCH' ? 'That is a voice-only room. Ask for a video room code.' : 'Could not join that video room.');
      voiceStreamRef.current = stream; setVoiceRoomType('video'); setVoiceMuted(false); setCameraOff(false); setVoiceRoomCode(code); setVoiceStatus('Camera and microphone connected');
    } catch (error) {
      voiceStreamRef.current?.getTracks().forEach((track) => track.stop()); voiceStreamRef.current = null;
      setVoiceError(error instanceof Error ? error.message : 'Could not join video room.');
    } finally { setVoiceConnecting(false); }
  }

  async function leaveVoiceRoom() {
    const code = voiceRoomCode;
    if (code) await fetch(`/api/voice/rooms/${encodeURIComponent(code)}/leave`, { method: 'POST', credentials: 'include' }).catch(() => undefined);
    voicePeersRef.current.forEach((_peer, id) => closeVoicePeer(id));
    voiceStreamRef.current?.getTracks().forEach((track) => track.stop());
    voiceStreamRef.current = null; setVoiceRoomCode(null); setVoiceRoomType('voice'); setRemoteVideoStreams({}); setVoiceParticipants([]); setVoiceMuted(false); setCameraOff(false); setVoiceStatus(''); setVoiceError(''); pendingVoiceIce.current.clear();
    const next = new URL(window.location.href); next.searchParams.delete('voice'); window.history.replaceState({}, '', next);
  }

  function toggleVoiceMute() {
    const nextMuted = !voiceMuted;
    voiceStreamRef.current?.getAudioTracks().forEach((track) => { track.enabled = !nextMuted; });
    setVoiceMuted(nextMuted);
  }

  function toggleCamera() {
    const nextOff = !cameraOff;
    voiceStreamRef.current?.getVideoTracks().forEach((track) => { track.enabled = !nextOff; });
    setCameraOff(nextOff);
  }

  useEffect(() => {
    if (!voiceRoomCode || !user) return;
    let cancelled = false;
    let busy = false;
    const poll = async () => {
      if (busy || cancelled) return;
      busy = true;
      try {
        const roomResponse = await fetch(`/api/voice/rooms/${encodeURIComponent(voiceRoomCode)}`, { credentials: 'include', cache: 'no-store' });
        const roomData = await roomResponse.json() as { participants?: VoiceParticipant[] };
        if (!roomResponse.ok || !roomData.participants) throw new Error('Voice room connection was lost.');
        if (cancelled) return;
        setVoiceParticipants(roomData.participants);
        if (window.location.search !== `?voice=${encodeURIComponent(voiceRoomCode)}`) { const next = new URL(window.location.href); next.searchParams.set('voice', voiceRoomCode); window.history.replaceState({}, '', next); }
        const currentIds = new Set(roomData.participants.map((person) => person.user_id));
        for (const [peerId] of voicePeersRef.current) if (!currentIds.has(peerId)) closeVoicePeer(peerId);
        for (const person of roomData.participants) {
          if (person.user_id !== user.id && user.id.localeCompare(person.user_id) < 0) {
            await connectVoicePeer(voiceRoomCode, person, true);
          }
        }
        const signalResponse = await fetch(`/api/voice/rooms/${encodeURIComponent(voiceRoomCode)}/signals?after=${voiceSignalCursor.current}`, { credentials: 'include', cache: 'no-store' });
        const signalData = await signalResponse.json() as { signals?: VoiceSignal[]; cursor?: number };
        if (!signalResponse.ok) throw new Error('Could not receive voice connection signals.');
        for (const signal of signalData.signals || []) {
          const sender = roomData.participants.find((person) => person.user_id === signal.sender_user_id);
          if (!sender) continue;
          let peer = voicePeersRef.current.get(sender.user_id);
          if (signal.signal_type === 'offer') {
            if (!peer) { await connectVoicePeer(voiceRoomCode, sender, false); peer = voicePeersRef.current.get(sender.user_id); }
            if (peer) {
              await peer.setRemoteDescription(signal.payload as RTCSessionDescriptionInit);
              const queued = pendingVoiceIce.current.get(sender.user_id) || [];
              pendingVoiceIce.current.delete(sender.user_id);
              for (const candidate of queued) await peer.addIceCandidate(candidate).catch(() => undefined);
              const answer = await peer.createAnswer(); await peer.setLocalDescription(answer);
              await sendVoiceSignal(voiceRoomCode, sender.user_id, 'answer', peer.localDescription);
            }
          } else if (signal.signal_type === 'answer' && peer) {
            await peer.setRemoteDescription(signal.payload as RTCSessionDescriptionInit);
          } else if (signal.signal_type === 'ice') {
            if (!peer) { await connectVoicePeer(voiceRoomCode, sender, false); peer = voicePeersRef.current.get(sender.user_id); }
            if (peer?.remoteDescription) await peer.addIceCandidate(signal.payload as RTCIceCandidateInit).catch(() => undefined);
            else {
              const pending = pendingVoiceIce.current.get(sender.user_id) || [];
              pending.push(signal.payload as RTCIceCandidateInit);
              pendingVoiceIce.current.set(sender.user_id, pending);
            }
          }
        }
        voiceSignalCursor.current = signalData.cursor ?? voiceSignalCursor.current;
        setVoiceStatus(`Connected · ${Math.max(0, roomData.participants.length - 1)} other ${roomData.participants.length === 2 ? 'person' : 'people'}`);
        setVoiceError('');
      } catch (error) {
        if (!cancelled) setVoiceError(error instanceof Error ? error.message : 'Voice connection interrupted.');
      } finally { busy = false; }
    };
    voiceSignalCursor.current = 0;
    void poll();
    const interval = window.setInterval(() => void poll(), 1200);
    return () => { cancelled = true; window.clearInterval(interval); };
  }, [voiceRoomCode, user?.id]);

  async function addMusicTrack(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMusicSaving(true); setMusicError('');
    try {
      const response = await fetch('/api/music/tracks', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: trackTitle, artist: trackArtist, audio_url: trackUrl }) });
      const data = await response.json() as { track?: MusicTrack; error?: string };
      if (!response.ok || !data.track) throw new Error(data.error === 'INVALID_AUDIO_URL' ? 'Use a direct HTTPS link to an audio file.' : 'Could not add this track.');
      setMusicTracks((existing) => [data.track!, ...existing]); setTrackTitle(''); setTrackArtist(''); setTrackUrl('');
    } catch (error) { setMusicError(error instanceof Error ? error.message : 'Could not add track.'); }
    finally { setMusicSaving(false); }
  }

  async function createMusicPlaylist(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMusicSaving(true); setMusicError('');
    try {
      const response = await fetch('/api/music/playlists', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: playlistName }) });
      const data = await response.json() as { playlist?: MusicPlaylist };
      if (!response.ok || !data.playlist) throw new Error('Could not create playlist.');
      setMusicPlaylists((existing) => [data.playlist!, ...existing]); setPlaylistName(''); setSelectedPlaylistId(data.playlist.id); setPlaylistTracks([]);
    } catch (error) { setMusicError(error instanceof Error ? error.message : 'Could not create playlist.'); }
    finally { setMusicSaving(false); }
  }

  async function addTrackToPlaylist(track: MusicTrack) {
    if (!selectedPlaylistId) { setMusicError('Choose a playlist first.'); return; }
    setMusicError('');
    try {
      const response = await fetch(`/api/music/playlists/${encodeURIComponent(selectedPlaylistId)}/tracks`, { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ track_id: track.id }) });
      if (!response.ok) throw new Error('Could not add track to playlist.');
      setPlaylistTracks((existing) => existing.some((item) => item.id === track.id) ? existing : [...existing, track]);
    } catch (error) { setMusicError(error instanceof Error ? error.message : 'Could not update playlist.'); }
  }

  function enqueueTrack(track: MusicTrack) {
    setMusicQueue((existing) => existing.some((item) => item.id === track.id) ? existing : [...existing, track]);
    if (!currentTrack) setCurrentTrack(track);
  }

  function playNextTrack() {
    setMusicQueue((existing) => { setCurrentTrack(existing[0] || null); return existing.slice(1); });
  }

  async function createInvite() {
    if (!selectedCommunityId) return;
    setInviteError('');
    try {
      const response = await fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/invites`, { method: 'POST', credentials: 'include' });
      const data = await response.json() as { invite?: { url: string }; error?: string };
      if (!response.ok || !data.invite) throw new Error(data.error === 'FORBIDDEN' ? 'Only community owners, admins, and moderators can create invites.' : 'Could not create invitation.');
      setInviteUrl(new URL(data.invite.url, window.location.origin).toString());
    } catch (error) {
      setInviteError(error instanceof Error ? error.message : 'Could not create invitation.');
    }
  }

  async function updateMemberRole(member: CommunityMember, role: string) {
    if (!selectedCommunityId || !['admin', 'moderator', 'member'].includes(role)) return;
    setManagementAction(member.user_id); setManagementError('');
    try {
      const response = await fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/members/${encodeURIComponent(member.user_id)}`, {
        method: 'PATCH', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role }),
      });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error === 'FORBIDDEN' ? 'Only the owner can change member roles.' : 'Could not update role.');
      setMembers((existing) => existing.map((item) => item.user_id === member.user_id ? { ...item, role: role as CommunityMember['role'] } : item));
    } catch (error) { setManagementError(error instanceof Error ? error.message : 'Could not update role.'); }
    finally { setManagementAction(''); }
  }

  async function removeMember(member: CommunityMember) {
    if (!selectedCommunityId || !window.confirm(`Remove ${member.name} from this community?`)) return;
    setManagementAction(member.user_id); setManagementError('');
    try {
      const response = await fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/members/${encodeURIComponent(member.user_id)}`, { method: 'DELETE', credentials: 'include' });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error === 'FORBIDDEN' ? 'You do not have permission to remove this member.' : 'Could not remove member.');
      setMembers((existing) => existing.filter((item) => item.user_id !== member.user_id));
    } catch (error) { setManagementError(error instanceof Error ? error.message : 'Could not remove member.'); }
    finally { setManagementAction(''); }
  }

  async function revokeInvite(invite: CommunityInvite) {
    if (!selectedCommunityId || !window.confirm('Revoke this invitation? Anyone using this link will no longer be able to join.')) return;
    setManagementAction(invite.id); setManagementError('');
    try {
      const response = await fetch(`/api/communities/${encodeURIComponent(selectedCommunityId)}/invites/${encodeURIComponent(invite.id)}`, { method: 'DELETE', credentials: 'include' });
      const data = await response.json() as { error?: string };
      if (!response.ok) throw new Error(data.error === 'FORBIDDEN' ? 'Only owners and admins can revoke invites.' : 'Could not revoke invitation.');
      setCommunityInvites((existing) => existing.filter((item) => item.id !== invite.id));
      if (inviteUrl.endsWith(invite.token)) setInviteUrl('');
    } catch (error) { setManagementError(error instanceof Error ? error.message : 'Could not revoke invitation.'); }
    finally { setManagementAction(''); }
  }

  async function joinInvite() {
    if (!inviteToken) return;
    if (!user) { setAuthOpen(true); return; }
    setInviteJoining(true); setInviteError('');
    try {
      const response = await fetch(`/api/invites/${encodeURIComponent(inviteToken)}/join`, { method: 'POST', credentials: 'include' });
      const data = await response.json() as { community?: Community; error?: string };
      if (!response.ok || !data.community) throw new Error(data.error === 'INVITE_INVALID' ? 'This invitation is invalid or has expired.' : 'Could not join community.');
      setCommunities((existing) => [data.community!, ...existing.filter((item) => item.id !== data.community!.id)]);
      setActive('Communities'); setSelectedCommunityId(data.community.id);
      setInviteToken(null); setInviteDetails(null);
      window.history.replaceState({}, '', '/');
    } catch (error) {
      setInviteError(error instanceof Error ? error.message : 'Could not join community.');
    } finally {
      setInviteJoining(false);
    }
  }

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const body = messageDraft.trim();
    if (!body || !selectedChannelId) return;
    setMessageSending(true); setChatError('');
    try {
      const response = await fetch(`/api/channels/${encodeURIComponent(selectedChannelId)}/messages`, { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ body }) });
      const data = await response.json() as { message?: Message; error?: string; detail?: string };
      if (!response.ok || !data.message) throw new Error(data.detail || data.error || 'Could not send message.');
      setMessages((existing) => [...existing, data.message!]); setMessageDraft('');
    } catch (error) { setChatError(error instanceof Error ? error.message : 'Could not send message.'); }
    finally { setMessageSending(false); }
  }
  async function createCommunity(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCommunityError('');
    setCommunitySaving(true);
    try {
      const response = await fetch('/api/communities', {
        method: 'POST', credentials: 'include',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: communityName, description: communityDescription }),
      });
      const data = await response.json() as { community?: Community; message?: string; error?: string };
      if (!response.ok || !data.community) throw new Error(data.message || (data.error === 'UNAUTHORIZED' ? 'Please sign in first.' : 'Could not create community.'));
      setCommunities((existing) => [data.community!, ...existing]);
      setCommunityName('');
      setCommunityDescription('');
    } catch (error) {
      setCommunityError(error instanceof Error ? error.message : 'Could not create community.');
    } finally {
      setCommunitySaving(false);
    }
  }

  if (window.location.pathname === '/consent') return <OAuthConsentPage />;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#home" aria-label="Diamond Bot home">
          <span className="brand-gem-clip"><img className="brand-mark-image" src="/diamond.gif" alt="" /></span>
          <span><strong>DIAMOND</strong><small>BOT PLATFORM</small></span>
        </a>
        <div className="workspace-label">YOUR WORKSPACE</div>
        <button className="workspace-switcher"><span className="workspace-avatar">D</span><span><strong>My communities</strong><small>Personal workspace</small></span><span className="chevron">⌄</span></button>
        <nav className="navigation" aria-label="Main navigation">
          <div className="nav-caption">PLATFORM</div>
          {sections.map((item) => (
            <button key={item.label} className={`nav-item ${active === item.label ? 'active' : ''}`} onClick={() => setActive(item.label)}>
              <span className="nav-icon">{item.icon}</span><span>{item.label}</span>
              {item.label === 'Messages' && <span className="nav-dot" />}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <span className="profile-gem-clip"><img className="profile-avatar-image" src={user?.image || '/diamond.gif'} alt="" /></span>
          <details className="profile-appearance"><summary className="profile-copy"><strong>{sessionPending ? 'Checking account…' : user?.name || 'Guest preview'}</strong><small>{user?.email || 'Sign in with your Diamond ID'}</small></summary><div className="profile-appearance-menu"><AppearanceSelect /></div></details>
          {user ? <button className="icon-button" aria-label="Sign out" onClick={() => void authClient.signOut()}>↗</button> : <button className="icon-button" aria-label="Sign in" onClick={() => setAuthOpen(true)}>＋</button>}
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar"><div className="breadcrumbs"><span>Diamond Bot</span><span className="crumb-separator">/</span><strong>{active}</strong></div><div className="top-actions"><details className="mobile-appearance"><summary>Appearance</summary><div className="profile-appearance-menu"><AppearanceSelect /></div></details><span className="status-pill"><i /> Account foundation</span><button className="help-button">Help & docs</button>{user ? <button className="sign-in-button" onClick={() => void authClient.signOut()}>Sign out <span>↗</span></button> : <button className="sign-in-button" onClick={() => setAuthOpen(true)} aria-label="Sign in with Diamond ID">Sign in with Diamond ID <span>↗</span></button>}</div></header>
        <section className="page-content">
          <div className="welcome-row"><div><div className="eyebrow">THE COMMUNITY PLATFORM</div><h1>{active === 'Overview' ? 'Your people. Your space.' : active}</h1><p>{current.detail}</p></div><span className="welcome-gem-clip"><img className="welcome-gem-image" src="/diamond.gif" alt="Animated Diamond Bot diamond" /></span></div>
          {inviteToken ? (
            <section className="empty-state invite-landing">
              <div className="empty-icon">✧</div><div className="eyebrow">YOU'RE INVITED</div>
              <h2>{inviteLoading ? 'Checking your invitation…' : inviteDetails ? `Join ${inviteDetails.community_name}` : 'Community invitation'}</h2>
              <p>{inviteError || inviteDetails?.description || (inviteDetails ? 'You have been invited to join this Diamond Bot community.' : 'Loading invitation details…')}</p>
              {inviteDetails && (user ? <button className="primary-button" onClick={() => void joinInvite()} disabled={inviteJoining}>{inviteJoining ? 'Joining…' : 'Join community'} <span>→</span></button> : <button className="primary-button" onClick={() => setAuthOpen(true)}>Sign in to join <span>→</span></button>)}
              <button className="text-button" onClick={() => { setInviteToken(null); window.history.replaceState({}, '', '/'); }}>Back to Diamond Bot</button>
            </section>
          ) : active === 'Overview' ? (
            <>
              <section className="hero-card"><div className="hero-copy"><div className="hero-kicker">WELCOME TO DIAMOND BOT</div><h2>Everything your community needs.<br /><em>All connected.</em></h2><p>Bring conversations, shared listening, watch parties, events, and community tools into one beautiful home.</p><div className="hero-actions"><button className="primary-button" onClick={() => setActive('Communities')}>Explore communities <span>→</span></button><button className="text-button" onClick={() => setAuthOpen(true)}>Create your account</button></div></div><div className="hero-art"><div className="orb orb-one"/><div className="orb orb-two"/><img className="diamond-art-image" src="/diamond.gif" alt="" /><div className="orbit orbit-one"/><div className="orbit orbit-two"/></div></section>
              <div className="section-heading"><div><h3>One platform, many possibilities</h3><p>Start with the essentials. Grow at your own pace.</p></div><span className="section-note">YOUR COMMUNITY HUB</span></div>
              <div className="feature-grid">
                <button className="feature-card" onClick={() => setActive('Messages')}><span className="feature-icon blue">▤</span><strong>Community chat</strong><span>Channels, conversations, and member presence.</span><b>Explore chat <i>↗</i></b></button>
                <button className="feature-card" onClick={() => setActive('Music')}><span className="feature-icon violet">♫</span><strong>Music rooms</strong><span>Shared listening, playlists, and synchronized queues.</span><b>Explore music <i>↗</i></b></button>
                <button className="feature-card" onClick={() => setActive('Watch parties')}><span className="feature-icon aqua">▷</span><strong>Watch parties</strong><span>Enjoy supported video together in real time.</span><b>Explore watch parties <i>↗</i></b></button>
                <button className="feature-card" onClick={() => setActive('Websites')}><span className="feature-icon gold">⚙</span><strong>Website integrations</strong><span>Install Diamond Bot on your own website or web app.</span><b>Explore tools <i>↗</i></b></button>
              </div>
              <div className="bottom-banner"><div><strong>Built for communities of every size.</strong><span>Your space is just getting started.</span></div><span className="banner-sparkle">✧</span></div>
            </>
          ) : active === 'Communities' ? (
            <section className="communities-page">
              {!user ? (
                <div className="empty-state"><div className="empty-icon">◇</div><div className="eyebrow">YOUR COMMUNITY SPACE</div><h2>Sign in to create your community.</h2><p>Your communities are private to your account until you invite people. Sign in or create an account to get started.</p><button className="primary-button" onClick={() => setAuthOpen(true)}>Sign in or create account <span>→</span></button></div>
              ) : (
                <>
                  <form className="community-create-card" onSubmit={(event) => void createCommunity(event)}>
                    <div><div className="eyebrow">START SOMETHING TOGETHER</div><h2>Create a community</h2><p>Your space gets an owner role and a general channel to start chatting.</p></div>
                    <label>Community name<input value={communityName} onChange={(event) => setCommunityName(event.target.value)} minLength={2} maxLength={60} placeholder="e.g. The Agents" required /></label>
                    <label>Description <span className="field-optional">OPTIONAL</span><textarea value={communityDescription} onChange={(event) => setCommunityDescription(event.target.value)} maxLength={280} placeholder="What is this community about?" rows={3} /></label>
                    {communityError && <p className="community-error" role="alert">{communityError}</p>}
                    <button className="primary-button" type="submit" disabled={communitySaving || communityName.trim().length < 2}>{communitySaving ? 'Creating…' : 'Create community'} <span>→</span></button>
                  </form>
                  {selectedCommunityId ? (
                    <section className="chat-workspace">
                      <div className="chat-workspace-head"><button className="chat-back-button" onClick={() => { setSelectedCommunityId(null); setSelectedChannelId(null); }}>← Your communities</button><div><h2>{communities.find((item) => item.id === selectedCommunityId)?.name}</h2><p>Community conversation space</p></div><button className="chat-back-button" onClick={() => void createInvite()}>＋ Create invite</button></div>{inviteUrl && <div className="invite-share-row"><span>{inviteUrl}</span><button className="chat-back-button" onClick={() => void navigator.clipboard.writeText(inviteUrl)}>Copy link</button></div>}{inviteError && <p className="community-error" role="alert">{inviteError}</p>}
                      <section className="community-management">
                        <div className="management-heading"><div><span className="eyebrow">COMMUNITY MANAGEMENT</span><h3>Members & invitations</h3></div><span>{members.length} MEMBERS</span></div>
                        {managementError && <p className="community-error" role="alert">{managementError}</p>}
                        {managementLoading ? <p className="chat-muted">Loading members and invitations…</p> : <>
                          <div className="member-list">{members.map((member) => <div className="member-row" key={member.user_id}>
                            <img src={member.image || '/diamond.gif'} alt="" /><div className="member-identity"><strong>{member.name}</strong><span>Joined {new Date(member.joined_at).toLocaleDateString()}</span></div>
                            <span className={`community-role role-${member.role}`}>{member.role}</span>
                            {communities.find((item) => item.id === selectedCommunityId)?.role === 'owner' && member.role !== 'owner' && <select aria-label={`Role for ${member.name}`} value={member.role} disabled={managementAction === member.user_id} onChange={(event) => void updateMemberRole(member, event.target.value)}><option value="member">Member</option><option value="moderator">Moderator</option><option value="admin">Admin</option></select>}
                            {member.role !== 'owner' && (communities.find((item) => item.id === selectedCommunityId)?.role === 'owner' || (communities.find((item) => item.id === selectedCommunityId)?.role === 'admin' && member.role === 'member')) && <button className="manage-remove" disabled={managementAction === member.user_id} onClick={() => void removeMember(member)}>Remove</button>}
                          </div>)}</div>
                          {communityInvites.length > 0 && <div className="invite-management"><div className="management-subhead">ACTIVE INVITATIONS</div>{communityInvites.map((invite) => <div className="invite-row" key={invite.id}><div><strong>Invite link</strong><span>Expires {new Date(invite.expires_at.replace(' ', 'T') + (invite.expires_at.includes('Z') ? '' : 'Z')).toLocaleDateString()}</span></div><button className="chat-back-button" onClick={() => void navigator.clipboard.writeText(new URL(`/invite/${invite.token}`, window.location.origin).toString())}>Copy</button>{['owner','admin'].includes(communities.find((item) => item.id === selectedCommunityId)?.role || '') && <button className="manage-remove" disabled={managementAction === invite.id} onClick={() => void revokeInvite(invite)}>Revoke</button>}</div>)}</div>}
                        </>}
                      </section>
                      <div className="chat-layout">
                        <aside className="channel-rail"><div className="channel-rail-title">CHANNELS</div>{channels.map((channel) => <button key={channel.id} className={`channel-choice ${selectedChannelId === channel.id ? 'selected' : ''}`} onClick={() => setSelectedChannelId(channel.id)}># {channel.name}</button>)}{!channels.length && !chatLoading && <p className="chat-muted">No channels yet.</p>}</aside>
                        <section className="message-panel"><div className="message-panel-head"><strong># {channels.find((item) => item.id === selectedChannelId)?.name || 'general'}</strong><span>Live updates · 4 sec</span></div>
                          <div className="message-list">{chatLoading ? <div className="chat-muted">Loading conversation…</div> : messages.length ? messages.map((message) => <article className="message-row" key={message.id}><img src={message.author_image || '/diamond.gif'} alt=""/><div><div className="message-meta"><strong>{message.author_name}</strong><time>{new Date(message.created_at).toLocaleString()}</time></div><p>{message.body}</p></div></article>) : <div className="chat-empty"><span>✧</span><strong>It's quiet in here.</strong><p>Send the first message to get the conversation started.</p></div>}</div>
                          {chatError && <p className="community-error chat-error" role="alert">{chatError}</p>}
                          <form className="message-composer" onSubmit={(event) => void sendMessage(event)}><input value={messageDraft} onChange={(event) => setMessageDraft(event.target.value)} maxLength={10000} placeholder={`Message #${channels.find((item) => item.id === selectedChannelId)?.name || 'general'}`} disabled={!selectedChannelId || messageSending}/><button type="submit" disabled={!messageDraft.trim() || !selectedChannelId || messageSending}>{messageSending ? 'Sending…' : 'Send'} <span>↑</span></button></form>
                        </section>
                      </div>
                    </section>
                  ) : (
                    <>
                      <div className="section-heading community-list-heading"><div><h3>Your communities</h3><p>Spaces you own or have joined. Select one to open its channels.</p></div><span className="section-note">{communities.length} {communities.length === 1 ? 'COMMUNITY' : 'COMMUNITIES'}</span></div>
                      {communitiesLoading ? <div className="community-empty">Loading your communities…</div> : communities.length ? (
                        <div className="community-grid">{communities.map((community) => <button className="community-card community-card-button" key={community.id} onClick={() => setSelectedCommunityId(community.id)}><div className="community-card-mark">{community.name.slice(0, 1).toUpperCase()}</div><div className="community-card-copy"><h3>{community.name}</h3><p>{community.description || 'A new space for your people.'}</p></div><span className="community-role">{community.role}</span><div className="community-card-footer"><span>#{community.slug}</span><span>Open community →</span></div></button>)}</div>
                      ) : <div className="community-empty">No communities yet. Create your first one above.</div>}
                    </>
                  )}
                </>
              )}
            </section>
          ) : (active === 'Voice rooms' || active === 'Video rooms') ? (
            <section className="voice-studio">
              <div className="voice-hero"><div><span className="eyebrow">{active === 'Video rooms' ? 'DIAMOND VIDEO · FACE-TO-FACE' : 'DIAMOND VOICE · LIVE CONVERSATIONS'}</span><h2>{active === 'Video rooms' ? <>See your people.<br/><em>Feel together.</em></> : <>Make it a<br/><em>real conversation.</em></>}</h2><p>{active === 'Video rooms' ? 'Start a private video room, share the code, and meet face to face. Camera and microphone access begin only when you join.' : 'Start a private room, invite friends with a short code, and talk live. Rooms support up to six people.'}</p></div><img src="/diamond.gif" alt=""/></div>
              {!user ? <div className="empty-state"><div className="empty-icon">◉</div><h2>Sign in to use {active === 'Video rooms' ? 'video' : 'voice'} rooms.</h2><p>Your microphone is only requested when you choose to join a room.</p><button className="primary-button" onClick={() => setAuthOpen(true)}>Sign in <span>→</span></button></div> : !voiceRoomCode ? <div className="voice-entry-grid">
                <section className="music-panel"><span className="eyebrow">HOST A ROOM</span><h3>Start a {active === 'Video rooms' ? 'video' : 'voice'} room</h3><p className="chat-muted">Create a private room and share its invite code with your people.</p><button className="primary-button" onClick={() => void (active === 'Video rooms' ? startVideoRoom() : startVoiceRoom())} disabled={voiceConnecting}>{voiceConnecting ? 'Connecting…' : active === 'Video rooms' ? '▣ Start video room' : '◉ Start voice room'}</button></section>
                <section className="music-panel"><span className="eyebrow">JOIN YOUR PEOPLE</span><h3>Enter a room code</h3><form className="music-playlist-form" onSubmit={(event) => void (active === 'Video rooms' ? joinVideoRoom(event) : joinVoiceRoom(event))}><input value={voiceRoomInput} onChange={(event) => setVoiceRoomInput(event.target.value.toUpperCase())} maxLength={8} placeholder="8-character code" required/><button className="chat-back-button" type="submit" disabled={voiceConnecting}>Join</button></form><p className="chat-muted">Room codes are private. You need an invitation from the host.</p></section>
              </div> : <section className="voice-live-panel">
                <div className="voice-live-heading"><div><span className="eyebrow">YOU'RE IN A LIVE ROOM</span><h3>{voiceRoomType === 'video' ? 'Diamond Video' : 'Diamond Voice'}</h3><p>{voiceParticipants.length} of 6 participants</p></div><div className="voice-live-code"><small>ROOM CODE</small><strong>{voiceRoomCode}</strong><button onClick={() => void navigator.clipboard.writeText(`${window.location.origin}/?voice=${voiceRoomCode}`)}>Copy invite code</button></div></div>
                <div className={voiceRoomType === 'video' ? 'voice-participants video-participants' : 'voice-participants'}>{voiceParticipants.map((person) => <div className={voiceRoomType === 'video' ? 'voice-participant video-participant' : 'voice-participant'} key={person.user_id}>{voiceRoomType === 'video' ? (person.user_id === user.id ? <video className="video-tile" autoPlay muted playsInline ref={(element) => { if (element && voiceStreamRef.current) element.srcObject = voiceStreamRef.current; }} /> : remoteVideoStreams[person.user_id] ? <video className="video-tile" autoPlay muted playsInline ref={(element) => { if (element && element.srcObject !== remoteVideoStreams[person.user_id]) element.srcObject = remoteVideoStreams[person.user_id]; }} /> : <div className="video-tile video-placeholder">{person.name.slice(0,1).toUpperCase()}</div>) : <div className="voice-avatar">{person.image ? <img src={person.image} alt=""/> : (person.name || '?').slice(0,1).toUpperCase()}</div>}<strong>{person.user_id === user.id ? 'You' : person.name}</strong><small>{person.user_id === user.id ? (voiceMuted ? 'Microphone muted' : voiceRoomType === 'video' ? (cameraOff ? 'Camera off' : 'Your camera & mic') : 'Your microphone') : 'In the room'}</small></div>)}</div>
                <div className="voice-controls"><button className={voiceMuted ? 'voice-control muted' : 'voice-control'} onClick={toggleVoiceMute} aria-pressed={voiceMuted}>{voiceMuted ? '♩ Unmute' : '♩ Mute microphone'}</button>{voiceRoomType === 'video' && <button className={cameraOff ? 'voice-control muted' : 'voice-control'} onClick={toggleCamera} aria-pressed={!cameraOff}>{cameraOff ? '▣ Turn camera on' : '▣ Turn camera off'}</button>}<button className="voice-control leave" onClick={() => void leaveVoiceRoom()}>Leave room</button></div>
                <p className="chat-muted">{voiceStatus || 'Connecting your audio…'}</p>
              </section>}
              {voiceError && <p className="community-error" role="alert">{voiceError}</p>}
              <p className="music-note-disclaimer">{voiceRoomType === 'video' ? 'Video uses your camera and microphone only after you grant permission. Camera preview and remote video appear while connected. Peer-to-peer networking may be blocked on some networks.' : 'Voice uses your device microphone only after you grant permission. A peer-to-peer connection is attempted; network restrictions may prevent some participants from connecting.'}</p>
            </section>
          ) : active === 'Music' ? (
            <section className="music-studio">
              {!user ? <div className="empty-state"><div className="empty-icon">♫</div><div className="eyebrow">YOUR PERSONAL MUSIC SPACE</div><h2>Sign in to start your library.</h2><p>Your tracks and playlists are private to your account. Sign in to build your collection.</p><button className="primary-button" onClick={() => setAuthOpen(true)}>Sign in <span>→</span></button></div> : <>
                <div className="music-hero"><div><div className="eyebrow">DIAMOND SOUND · PERSONAL LIBRARY</div><h2>Your soundtrack.<br/><em>Your space.</em></h2><p>Add direct audio links, build playlists, and line up your next listening session.</p></div><img src="/diamond.gif" alt=""/></div>
                {musicError && <p className="community-error" role="alert">{musicError}</p>}
                <div className="music-grid">
                  <section className="music-panel">
                    <div className="music-panel-heading"><div><span className="eyebrow">COLLECTION</span><h3>Your music library</h3></div><span>{musicTracks.length} TRACKS</span></div>
                    <form className="music-add-form" onSubmit={(event) => void addMusicTrack(event)}>
                      <label>Track title<input value={trackTitle} onChange={(event) => setTrackTitle(event.target.value)} maxLength={100} placeholder="e.g. Midnight drive" required/></label>
                      <label>Artist <span className="field-optional">OPTIONAL</span><input value={trackArtist} onChange={(event) => setTrackArtist(event.target.value)} maxLength={100} placeholder="Artist name"/></label>
                      <label>Direct audio URL<input type="url" value={trackUrl} onChange={(event) => setTrackUrl(event.target.value)} placeholder="https://…/track.mp3" required/></label>
                      <button className="primary-button" type="submit" disabled={musicSaving || !trackTitle.trim() || !trackUrl.trim()}>{musicSaving ? 'Saving…' : '＋ Add to library'}</button>
                    </form>
                    {musicLoading ? <div className="community-empty">Loading your library…</div> : <div className="music-track-list">{musicTracks.map((track) => <div className={`music-track-row ${currentTrack?.id === track.id ? 'playing' : ''}`} key={track.id}><button className="music-track-main" onClick={() => { setCurrentTrack(track); setMusicQueue((queue) => queue.filter((item) => item.id !== track.id)); }}><span className="music-note">♫</span><span><strong>{track.title}</strong><small>{track.artist || 'Unknown artist'}</small></span></button><button className="music-small-action" onClick={() => enqueueTrack(track)} aria-label={`Add ${track.title} to queue`}>＋ Queue</button><button className="music-small-action" onClick={() => void createListeningRoom(track)}>♫ Start room</button>{selectedPlaylistId && <button className="music-small-action" onClick={() => void addTrackToPlaylist(track)}>＋ Playlist</button>}</div>)}</div>}
                  </section>
                  <section className="music-panel">
                    <div className="music-panel-heading"><div><span className="eyebrow">YOUR MIXES</span><h3>Playlists</h3></div><span>{musicPlaylists.length} PLAYLISTS</span></div>
                    <form className="music-playlist-form" onSubmit={(event) => void createMusicPlaylist(event)}><input value={playlistName} onChange={(event) => setPlaylistName(event.target.value)} maxLength={60} placeholder="Name a new playlist…" required/><button className="chat-back-button" type="submit" disabled={musicSaving || !playlistName.trim()}>Create</button></form>
                    <div className="music-playlist-list">{musicPlaylists.map((playlist) => <button key={playlist.id} className={`music-playlist-choice ${selectedPlaylistId === playlist.id ? 'selected' : ''}`} onClick={() => setSelectedPlaylistId(playlist.id)}><span>♫</span><strong>{playlist.name}</strong><small>Open playlist →</small></button>)}{!musicPlaylists.length && <div className="community-empty">Your first playlist is waiting.</div>}</div>
                    {selectedPlaylistId && <div className="music-selected-playlist"><div className="management-subhead">{musicPlaylists.find((item) => item.id === selectedPlaylistId)?.name || 'PLAYLIST'}</div>{playlistTracks.length ? playlistTracks.map((track) => <button key={track.id} onClick={() => setCurrentTrack(track)}>{track.title} <span>▶</span></button>) : <p className="chat-muted">No tracks in this playlist yet. Add one from your library.</p>}</div>}
                  </section>
                </div>
                <section className="music-room-panel">
                  <div className="music-room-heading"><div><span className="eyebrow">LISTEN TOGETHER</span><h3>Shared listening room</h3><p>Bring friends into the same room and keep playback in sync.</p></div><span className="music-room-gem">✧</span></div>
                  {!musicRoomCode ? <form className="music-room-join" onSubmit={(event) => void joinListeningRoom(event)}><input value={roomCodeInput} onChange={(event) => setRoomCodeInput(event.target.value.toUpperCase())} maxLength={12} placeholder="Enter a 12-character room code"/><button className="chat-back-button" type="submit">Join room</button></form> : <div className="music-room-live">
                    <div><span className="eyebrow">ROOM CODE</span><strong>{musicRoomCode}</strong><small>{musicRoom?.participants.length ?? 0} listening {musicRoom?.participants.length === 1 ? 'member' : 'members'}</small></div>
                    <div className="music-room-actions"><button className="music-small-action" onClick={() => void navigator.clipboard.writeText(`${window.location.origin}/?listen=${musicRoomCode}`)}>Copy invite link</button><button className="music-small-action" onClick={leaveListeningRoom}>Leave room</button></div>
                    {roomLoading && <span className="chat-muted">Connecting…</span>}
                  </div>}
                  {roomError && <p className="community-error" role="alert">{roomError}</p>}
                  {musicRoom && <div className="music-room-now"><span className="music-note">♫</span><div><strong>{musicRoom.track.title}</strong><small>{musicRoom.track.artist || 'Unknown artist'} · {musicRoom.owner_user_id === user?.id ? 'You are hosting' : 'Hosted listening session'}</small></div>{musicRoom.owner_user_id !== user?.id && <button className="music-small-action" onClick={() => { setListeningEnabled(true); void audioRef.current?.play().catch(() => setRoomError('Tap play in your browser to start listening.')); }}>Listen here</button>}</div>}
                </section>
                <section className="music-player">
                  <div className="music-player-copy"><span className="eyebrow">{musicRoom ? 'SHARED NOW PLAYING' : 'NOW PLAYING'}</span><strong>{musicRoom?.track.title || currentTrack?.title || 'Choose a track to begin'}</strong><small>{musicRoom?.track.artist || currentTrack?.artist || 'Diamond Bot Music'}</small></div>
                  {(musicRoom?.track || currentTrack) ? <audio ref={audioRef} controls={!musicRoom || musicRoom.owner_user_id === user?.id} preload="none" src={(musicRoom?.track || currentTrack)!.audio_url} onEnded={() => { if (!musicRoom) playNextTrack(); }} onPlay={() => { if (musicRoom?.owner_user_id === user?.id) void updateRoomPlayback(true); }} onPause={() => { if (musicRoom?.owner_user_id === user?.id) void updateRoomPlayback(false); }} onSeeked={() => { if (musicRoom?.owner_user_id === user?.id && audioRef.current) void updateRoomPlayback(!audioRef.current.paused, audioRef.current.currentTime); }} onTimeUpdate={() => { if (musicRoom?.owner_user_id === user?.id && audioRef.current && Date.now() - lastRoomSyncAt.current > 5000) { lastRoomSyncAt.current = Date.now(); void updateRoomPlayback(true, audioRef.current.currentTime); } }} /> : <div className="music-player-idle">Your player is ready when you are.</div>}
                  <div className="music-queue"><span>UP NEXT · {musicQueue.length}</span>{musicQueue.slice(0,4).map((track) => <button key={track.id} onClick={() => { setCurrentTrack(track); setMusicQueue((queue) => queue.filter((item) => item.id !== track.id)); }}>{track.title} <small>▶</small></button>)}</div>
                </section>
                <p className="music-note-disclaimer">Diamond Bot plays direct audio URLs you have permission to use. Streaming providers and protected video links are not direct audio files.</p>
              </>}
            </section>
          ) : active === 'Watch parties' ? (
            <section className="watch-studio">
              <div className="watch-hero"><div><div className="eyebrow">DIAMOND WATCH · TOGETHER, IN SYNC</div><h2>Same moment.<br/><em>Same room.</em></h2><p>Host a private movie night with a direct video link and share one code. Playback stays synced for everyone in the room.</p></div><img src="/diamond.gif" alt=""/></div>
              {!user ? <div className="empty-state"><div className="empty-icon">▷</div><h2>Sign in to host a watch party.</h2><p>Your private rooms and invitations are connected to your Diamond Bot account.</p><button className="primary-button" onClick={() => setAuthOpen(true)}>Sign in <span>→</span></button></div> : !watchRoomCode ? <div className="watch-entry-grid">
                <form className="watch-panel" onSubmit={(event) => void createWatchParty(event)}><span className="eyebrow">HOST A ROOM</span><h3>Start movie night</h3><label>Room name<input value={watchTitle} onChange={(event) => setWatchTitle(event.target.value)} maxLength={80} required placeholder="Friday movie night"/></label><label>Direct video URL<input type="url" value={watchVideoUrl} onChange={(event) => setWatchVideoUrl(event.target.value)} required placeholder="https://…/movie.mp4"/></label><button className="primary-button" type="submit" disabled={watchLoading || !watchTitle.trim() || !watchVideoUrl.trim()}>{watchLoading ? 'Creating room…' : '▷ Create watch party'}</button><p className="music-note-disclaimer">For this first version, use a direct HTTPS MP4, WebM, or Ogg video file you have permission to share. YouTube, Netflix, and protected streaming links are not supported as direct video files.</p></form>
                <form className="watch-panel" onSubmit={joinWatchParty}><span className="eyebrow">JOIN YOUR PEOPLE</span><h3>Enter a room code</h3><input value={watchJoinCode} onChange={(event) => setWatchJoinCode(event.target.value.toUpperCase())} maxLength={10} placeholder="10-character code" required/><button className="chat-back-button" type="submit">Join watch party</button><p className="chat-muted">Ask the host to share their private room code or invite link.</p></form>
              </div> : <section className="watch-live-panel">
                {watchLoading && !watchRoom ? <p className="chat-muted">Connecting to your watch party…</p> : watchRoom ? <>
                  <div className="watch-live-heading"><div><span className="eyebrow">PRIVATE WATCH PARTY</span><h3>{watchRoom.title}</h3><p>{watchRoom.participants.length} {watchRoom.participants.length === 1 ? 'person' : 'people'} in the room · {watchRoom.owner_user_id === user.id ? 'You are hosting' : 'Hosted by a community member'}</p></div><div className="watch-room-code"><small>ROOM CODE</small><strong>{watchRoom.code}</strong><button onClick={() => void navigator.clipboard.writeText(`${window.location.origin}/?watch=${watchRoom.code}`)}>Copy invite link</button></div></div>
                  <video ref={watchVideoRef} className="watch-video" src={watchRoom.video_url} playsInline preload="metadata" controls={watchRoom.owner_user_id === user.id} onPlay={() => { if (watchRoom.owner_user_id === user.id) void updateWatchPlayback(true); }} onPause={() => { if (watchRoom.owner_user_id === user.id) void updateWatchPlayback(false); }} onSeeked={() => { if (watchRoom.owner_user_id === user.id && watchVideoRef.current) void updateWatchPlayback(!watchVideoRef.current.paused, watchVideoRef.current.currentTime); }} onTimeUpdate={() => { if (watchRoom.owner_user_id === user.id && watchVideoRef.current && Date.now() - lastWatchSyncAt.current > 4500) { lastWatchSyncAt.current = Date.now(); void updateWatchPlayback(true, watchVideoRef.current.currentTime); } }} />
                  {watchRoom.owner_user_id !== user.id && <button className="primary-button" onClick={() => { setWatchPlaybackEnabled(true); void watchVideoRef.current?.play().catch(() => setWatchPlaybackEnabled(false)); }}>{watchPlaybackEnabled ? 'Playback enabled' : '▶ Enable synced playback'}</button>}
                  <div className="watch-participants">{watchRoom.participants.map((person) => <span key={person.user_id}>✧ {person.user_id === user.id ? 'You' : person.name}</span>)}</div>
                  <div className="voice-controls"><button className="voice-control leave" onClick={() => void leaveWatchParty()}>Leave watch party</button></div>
                </> : null}
              </section>}
              {watchError && <p className="community-error" role="alert">{watchError}</p>}
            </section>
          ) : active === 'Websites' ? (
            <SitesDashboard signedIn={Boolean(user)} onSignIn={() => setAuthOpen(true)} />
          ) : (
            <section className="empty-state"><div className="empty-icon">{current.icon}</div><div className="eyebrow">COMING TO DIAMOND BOT</div><h2>{active} is part of the plan.</h2><p>{current.detail} This area is a starting point for the platform build. Its real features will be connected in upcoming development steps.</p><button className="primary-button" onClick={() => setActive('Overview')}>Back to overview <span>→</span></button></section>
          )}
          <footer className="page-footer"><span>DIAMOND BOT</span><span><a href="/jeffrey-gustave">About DIAMOND</a> · <a href="https://diamondofficial.pages.dev/">DIAMOND Official</a></span></footer>
        </section>
      </main>
      {authOpen && <AuthDialog onClose={() => setAuthOpen(false)} />}
    </div>
  );
}

export default App;
