// FolderChecker の本体（監視・照合・ごみ箱への移動・一覧の作成）。
// FolderChecker.ps1 が起動時に読み込んでコンパイルする。Windows PowerShell 5.1 でも動くよう C# 5 の書き方に限っている。
//
// しくみの要点
//   ・ファイルの一覧（索引）はメモリ上に持ち、エンジン用のスレッド 1 本だけが読み書きする。
//   ・内容の比較は 2 段階。まず「サイズ + 先頭・中央・末尾の抜き取り」で違いを見分け、
//     それも一致したものだけ全体の SHA-256 を計算する。
//   ・計算したハッシュは state\cache.bin に保存し、次回の起動では読み直さない。
//   ・Scan = 'Once' のときは、ファイルの一覧そのものも保存する。フォルダ全体を読む（スキャンする）のは最初の 1 回だけで、
//     以後は「保存した一覧 + Windows からの変更の通知」で動く。変わった分は state\changes.bin に追記していく。
//   ・ごみ箱へ移動する直前には、保存してあるハッシュを信用せず、両方のファイルを必ず読み直して確かめる。
//     保存した一覧が実際とずれていても（起動していない間に消えた・書き換わった）、誤って移動することはない。

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using FILETIME = System.Runtime.InteropServices.ComTypes.FILETIME;

namespace FolderCheckerEngine
{
    // ------------------------------------------------------------------ 設定と通知

    public sealed class Settings
    {
        public string[] Folders = new string[0];
        public bool Recursive = true;
        public string Action = "Trash";               // Trash / Warn
        public string ExistingDuplicates = "Report";  // Report / Trash / Ignore
        public string ExistingVerify = "Quick";       // Quick / Full
        public string SameName = "Warn";              // Warn / Ignore
        public bool SameNameIgnoreCase = false;
        public int SameNameMaxCopies = 10;
        public bool SameNameSkipNumbered = true;
        public bool SameNameIgnoreCopyNumber = true;  // 「名前 (1).txt」を「名前.txt」と同じ名前として扱う
        public int SameNameMaxNumbered = 10;          // 番号違いを合わせた数がこれより多い名前は、番号違いをまとめない
        public string[] SameNameInclude = new string[0];
        public string[] SameNameExclude = new string[0];
        public string ProgramFolders = "Skip";        // Skip / Include
        public string[] NotProgramFolders = new string[0];
        public string[] Include = new string[0];
        public string[] Exclude = new string[0];
        public long MinSizeBytes = 1;
        public double SettleSeconds = 2;
        public double FolderQuietSeconds = 30;
        public string Scan = "Once";                  // Once / EveryStart
        public double RescanMinutes = 0;
        public string LogFile;
        public string StateDir;
        public string ReportDir;
        public bool EchoConsole = true;
        public string[] StartupNotes = new string[0]; // 起動時にログへ書く注意書き
        public long RecycleLimitOverride = 0;         // 試験用（ごみ箱の容量をこの値とみなす）
    }

    public sealed class Notice
    {
        public string Time;
        public string Kind;
        public string Target;
        public string Other;
        public string Note;
        // 組の知らせで、比べた結果を画面に出すための文章（複数行）
        public string TargetInfo;   // 対象のサイズとハッシュ値
        public string OtherInfo;    // 相手のサイズとハッシュ値
        public string Compare;      // サイズとハッシュ値の比較結果
    }

    // 警告画面で利用者が削除を選んだファイル 1 個分の依頼。終わると Error に結果を入れて返す
    public sealed class DeleteRequest
    {
        public string Path;
        public long Size;     // 確認画面に出した時点のサイズと更新日時。変わっていたら削除しない
        public long MTime;
        public string Partner; // 重複として消すときの、残す方のファイル。移動する前に全体を読み比べる（重複でなければ空）
        public string Error;  // できなかった理由（できたときは null）
        public Notice Compared; // 移動する前に全体を読み比べたときの結果（Path が対象、Partner が相手）
    }

    // ------------------------------------------------------------------ Windows API

    public static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }

        // 64 ビット プロセス用のレイアウト（起動時に 64 ビットであることを確認している）
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHFILEOPSTRUCT
        {
            public IntPtr hwnd;
            public uint wFunc;
            public string pFrom;
            public string pTo;
            public ushort fFlags;
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            public string lpszProgressTitle;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll")]
        private static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll")]
        private static extern bool SetThreadPriority(IntPtr hThread, int nPriority);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHFileOperationW(ref SHFILEOPSTRUCT lpFileOp);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        public static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint flags);

        // 作業中のウィンドウからフォーカスを奪わずに、ほかのウィンドウより手前に表示する。
        // Form.TopMost は使わないこと: ウィンドウを作る時点で（まだ見えていなくても）フォーカスを取りにいくため、
        // 入力中のアプリやゲームからフォーカスが外れてしまう。
        public static void ShowTopMostNoActivate(IntPtr hWnd)
        {
            const uint NoSize = 0x1, NoMove = 0x2, NoActivate = 0x10;
            SetWindowPos(hWnd, new IntPtr(-1), 0, 0, 0, 0, NoSize | NoMove | NoActivate);   // -1 = HWND_TOPMOST
            ShowWindow(hWnd, 4);                                                           // 4 = SW_SHOWNOACTIVATE
        }

        internal static bool GetInfo(SafeFileHandle handle, out long size, out long mtime, out uint volume, out ulong index)
        {
            size = 0; mtime = 0; volume = 0; index = 0;
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info)) return false;
            size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
            mtime = ((long)info.LastWriteTime.dwHighDateTime << 32) | (uint)info.LastWriteTime.dwLowDateTime;
            volume = info.VolumeSerialNumber;
            index = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
            return true;
        }

        // シンボリックリンク / ジャンクションなら true。OneDrive などのクラウド用の印は false。
        // 判定できなかった場合は安全側に倒して true（＝対象外）を返す。
        internal static bool IsLink(string path)
        {
            WIN32_FIND_DATA data;
            IntPtr handle = FindFirstFileW(path, out data);
            if (handle == new IntPtr(-1)) return true;
            FindClose(handle);
            const uint ReparsePoint = 0x400;
            const uint NameSurrogate = 0x20000000;
            return (data.dwFileAttributes & ReparsePoint) != 0 && (data.dwReserved0 & NameSurrogate) != 0;
        }

        // ごみ箱へ移動する。0 以外の戻り値は失敗。
        // FOF_WANTNUKEWARNING: ごみ箱に入れられず完全に削除されてしまう場合は、黙って消さずに Windows の確認画面を出させる。
        internal static int Recycle(string path)
        {
            const uint FO_DELETE = 3;
            const int FOF_SILENT = 0x0004;
            const int FOF_NOCONFIRMATION = 0x0010;
            const int FOF_ALLOWUNDO = 0x0040;
            const int FOF_NOERRORUI = 0x0400;
            const int FOF_NO_CONNECTED_ELEMENTS = 0x2000;   // 「xxx.html」と「xxx_files」を道連れにしない
            const int FOF_WANTNUKEWARNING = 0x4000;

            var op = new SHFILEOPSTRUCT();
            op.wFunc = FO_DELETE;
            op.pFrom = path + "\0\0";
            op.fFlags = (ushort)(FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI | FOF_NO_CONNECTED_ELEMENTS | FOF_WANTNUKEWARNING);
            int result = SHFileOperationW(ref op);
            if (result == 0 && op.fAnyOperationsAborted) return 1223;   // ERROR_CANCELLED
            return result;
        }

        // "{xxxxxxxx-...}" の形のボリューム ID。取得できなければ null
        internal static string VolumeGuid(string root)
        {
            try
            {
                var buffer = new StringBuilder(64);
                if (!GetVolumeNameForVolumeMountPointW(root, buffer, 64)) return null;
                string text = buffer.ToString();
                int open = text.IndexOf('{');
                int close = text.IndexOf('}');
                if (open < 0 || close < open) return null;
                return text.Substring(open, close - open + 1);
            }
            catch { return null; }
        }

        // 呼び出したスレッドのディスク読み取りを「低優先度」にする（他のアプリの読み書きを邪魔しない）
        internal static void BeginBackgroundMode()
        {
            try { SetThreadPriority(GetCurrentThread(), 0x00010000); } catch { }
        }
    }

    // ------------------------------------------------------------------ 小道具

    internal static class Util
    {
        public static readonly StringComparer IC = StringComparer.OrdinalIgnoreCase;
        public const StringComparison ICmp = StringComparison.OrdinalIgnoreCase;

        public static string Combine(string dir, string name)
        {
            return dir[dir.Length - 1] == '\\' ? dir + name : dir + "\\" + name;
        }

        // 親フォルダ。ドライブの直下（"W:\"）より上は null
        public static string Parent(string path)
        {
            int i = path.LastIndexOf('\\');
            if (i <= 0 || i == path.Length - 1) return null;
            if (i == 2 && path[1] == ':') return path.Substring(0, 3);
            return path.Substring(0, i);
        }

        public static string NameOf(string path)
        {
            int i = path.LastIndexOf('\\');
            return i < 0 ? path : path.Substring(i + 1);
        }

        public static bool IsUnder(string path, string dir)
        {
            if (path.Length <= dir.Length || !path.StartsWith(dir, ICmp)) return false;
            return dir[dir.Length - 1] == '\\' || path[dir.Length] == '\\';
        }

        public static bool IsSameOrUnder(string path, string dir)
        {
            return string.Equals(path, dir, ICmp) || IsUnder(path, dir);
        }

        public static bool AnySameOrUnder(List<string> dirs, string path)
        {
            for (int i = 0; i < dirs.Count; i++) if (IsSameOrUnder(path, dirs[i])) return true;
            return false;
        }

        public static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        public static int BytesCompare(byte[] a, byte[] b)
        {
            if (a == null) return b == null ? 0 : 1;
            if (b == null) return -1;
            for (int i = 0; i < a.Length && i < b.Length; i++)
            {
                if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
            }
            return a.Length.CompareTo(b.Length);
        }

        public static bool HasExtension(string name, string extension)
        {
            return name.Length > extension.Length && name.EndsWith(extension, ICmp);
        }

        // 「001.jpg」「12 (2).png」のように、拡張子を除いた部分が数字と区切り記号だけの名前
        public static bool IsNumbered(string name)
        {
            int dot = name.LastIndexOf('.');
            int end = dot > 0 ? dot : name.Length;
            bool digit = false;
            for (int i = 0; i < end; i++)
            {
                char c = name[i];
                if (c >= '0' && c <= '9') digit = true;
                else if (c != ' ' && c != '_' && c != '-' && c != '(' && c != ')' && c != '.') return false;
            }
            return digit;
        }

        // 同じ名前のファイルがすでにあるフォルダへ保存すると、Windows やブラウザーは「名前 (1).txt」「名前(2).txt」のように番号を付ける。
        // その番号を取り除いた名前を返す。付いていなければ name そのもの（同じオブジェクト）を返す
        public static string StripCopyNumber(string name)
        {
            string current = name;
            for (int round = 0; round < 3; round++)   // 「名前 (1) (1).txt」のように重なることがある
            {
                string next = StripCopyNumberOnce(current);
                if ((object)next == (object)current) break;
                current = next;
            }
            return current;
        }

        private static string StripCopyNumberOnce(string name)
        {
            if (name.Length < 4) return name;   // いちばん短くても「a(1)」
            // 番号の後ろは、名前の終わりか拡張子（「.tar.gz」のような 2 つ重ねまで）に限る
            int tail = name.Length;
            for (int extensions = 0; extensions <= 2; extensions++)
            {
                if (extensions > 0)
                {
                    int dot = name.LastIndexOf('.', tail - 1);
                    if (dot <= 0 || !LooksLikeExtension(name, dot + 1, tail)) break;
                    tail = dot;
                }
                int cut = CopyNumberStart(name, tail);
                if (cut > 0) return name.Substring(0, cut) + name.Substring(tail);
            }
            return name;
        }

        private static bool LooksLikeExtension(string name, int start, int end)
        {
            if (end - start < 1 || end - start > 10) return false;
            for (int i = start; i < end; i++)
            {
                char c = name[i];
                if (char.IsWhiteSpace(c) || c == '(' || c == ')' || c == '\uFF08' || c == '\uFF09') return false;
            }
            return true;
        }

        // name の end の直前が「(1)」〜「(999)」（全角のかっこ・数字も可）なら、取り除く部分の先頭の位置を返す。違えば -1。
        // 「(01)」のように 0 で始まるものや 4 桁以上のもの（年など）は、自動で付いた番号ではないので対象にしない
        private static int CopyNumberStart(string name, int end)
        {
            int i = end - 1;
            if (i < 3) return -1;
            if (name[i] != ')' && name[i] != '\uFF09') return -1;
            i--;
            int digits = 0;
            while (i >= 0 && ((name[i] >= '0' && name[i] <= '9') || (name[i] >= '\uFF10' && name[i] <= '\uFF19')))
            {
                if (++digits > 3) return -1;
                i--;
            }
            if (digits == 0 || i < 0) return -1;
            if (name[i + 1] == '0' || name[i + 1] == '\uFF10') return -1;
            if (name[i] != '(' && name[i] != '\uFF08') return -1;
            i--;
            while (i >= 0 && (name[i] == ' ' || name[i] == '\u3000')) i--;
            return i < 0 ? -1 : i + 1;   // 番号しかない名前は対象外
        }

        public static string SizeText(long bytes)
        {
            if (bytes >= 1073741824L) return (bytes / 1073741824.0).ToString("N1") + " GB";
            if (bytes >= 1048576L) return (bytes / 1048576.0).ToString("N1") + " MB";
            return (bytes / 1024.0).ToString("N1") + " KB";
        }
    }

    // ワイルドカード（* と ?）。[ ] はファイル名によく使われるので、特別扱いせず文字どおりに比べる
    internal sealed class Wild
    {
        private readonly int kind;
        private readonly string text;
        private readonly Regex regex;

        public Wild(string pattern)
        {
            int stars = 0;
            foreach (char c in pattern) if (c == '*') stars++;
            bool question = pattern.IndexOf('?') >= 0;
            int last = pattern.Length - 1;
            if (!question && stars == 0) { kind = 0; text = pattern; }
            else if (!question && stars == 1 && pattern[0] == '*') { kind = 1; text = pattern.Substring(1); }
            else if (!question && stars == 1 && pattern[last] == '*') { kind = 2; text = pattern.Substring(0, last); }
            else if (!question && stars == 2 && pattern.Length >= 2 && pattern[0] == '*' && pattern[last] == '*') { kind = 3; text = pattern.Substring(1, last - 1); }
            else
            {
                kind = 4;
                var sb = new StringBuilder("^");
                foreach (char c in pattern)
                {
                    if (c == '*') sb.Append(".*");
                    else if (c == '?') sb.Append('.');
                    else sb.Append(Regex.Escape(c.ToString()));
                }
                sb.Append('$');
                regex = new Regex(sb.ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
            }
        }

        public bool IsMatch(string value)
        {
            switch (kind)
            {
                case 0: return string.Equals(value, text, Util.ICmp);
                case 1: return value.EndsWith(text, Util.ICmp);
                case 2: return value.StartsWith(text, Util.ICmp);
                case 3: return value.IndexOf(text, Util.ICmp) >= 0;
                default: return regex.IsMatch(value);
            }
        }
    }

    // \ を含むパターンはフルパス、含まないものはファイル名に対して判定する
    internal sealed class PatternSet
    {
        private readonly Wild[] names;
        private readonly Wild[] paths;

        public PatternSet(IEnumerable<string> items)
        {
            var nameList = new List<Wild>();
            var pathList = new List<Wild>();
            if (items != null)
            {
                foreach (string item in items)
                {
                    if (item == null) continue;
                    string pattern = item.Trim().Replace('/', '\\');
                    if (pattern.Length == 0) continue;
                    if (pattern.IndexOf('\\') >= 0) pathList.Add(new Wild(pattern)); else nameList.Add(new Wild(pattern));
                }
            }
            names = nameList.ToArray();
            paths = pathList.ToArray();
        }

        public bool IsEmpty { get { return names.Length == 0 && paths.Length == 0; } }

        public bool MatchFile(string name, string fullPath)
        {
            for (int i = 0; i < names.Length; i++) if (names[i].IsMatch(name)) return true;
            for (int i = 0; i < paths.Length; i++) if (paths[i].IsMatch(fullPath)) return true;
            return false;
        }

        // フォルダそのもの（"…\フォルダ\" の形でも、末尾の \ なしでも一致を見る）
        public bool MatchDir(string dir)
        {
            if (paths.Length == 0 && names.Length == 0) return false;
            string bare = dir[dir.Length - 1] == '\\' ? dir.Substring(0, dir.Length - 1) : dir;
            string slashed = bare + "\\";
            for (int i = 0; i < paths.Length; i++) if (paths[i].IsMatch(slashed) || paths[i].IsMatch(bare)) return true;
            return false;
        }
    }

    // ------------------------------------------------------------------ 索引の部品

    internal static class F
    {
        public const int Name = 1;            // 同名チェックの対象
        public const int Dup = 2;             // 重複チェックの対象
        public const int NameNotified = 4;    // 同名・内容違いを知らせ済み
        public const int DupNotified = 8;     // 重複を知らせ済み
        public const int Restored = 16;       // 利用者がごみ箱から戻した（もう自動では動かさない）
        public const int HashFailed = 32;     // 読めなかった（次の再スキャンまで後回し）
        public const int JobQueued = 64;
        public const int Dead = 128;          // 索引から外した
        public const int TrashQueued = 256;
        public const int TrashFailed = 512;
        public const int CopyNumber = 1024;   // 名前に「 (1)」のような番号が付いている（同名チェックでは番号を除いた名前で引く）
        public const int Persist = NameNotified | DupNotified | Restored;
    }

    internal sealed class HashData
    {
        public byte[] Quick;       // 16 バイト: サイズ + 先頭・中央・末尾の抜き取りから作った目印
        public byte[] Full;        // 32 バイト: 全体の SHA-256
        public long FreshStamp;    // Full を「どの確認のときに」読み直して計算したか（その確認の間だけ信用する）
        public uint Volume;
        public ulong FileIndex;
    }

    internal sealed class DirNode
    {
        public string Path;
        public Dictionary<string, FileEntry> Files = new Dictionary<string, FileEntry>(Util.IC);
        public int Gen;
    }

    internal sealed class FileEntry
    {
        public DirNode Dir;
        public string Name;
        public long Size;
        public long MTime;
        public long CTime;
        public int Flags;
        public HashData H;
        public FileEntry NextSize, PrevSize;
        public FileEntry NextName, PrevName;

        public string FullPath { get { return Util.Combine(Dir.Path, Name); } }
        public bool IsDead { get { return (Flags & F.Dead) != 0; } }
    }

    internal sealed class CacheRec
    {
        public long Size, MTime, CTime;
        public int Flags;
        public HashData H;
    }

    internal sealed class PendingItem
    {
        public long Due;
        public int Tries;
        public bool Created;      // 新しく現れたファイル（索引と同じ状態でも改めて確認する）
        public long Order;        // 確認する順番（古いものから）
        public FileEntry Carry;   // 名前だけ変わった既知のファイル（ハッシュなどを引き継ぐ）
    }

    internal struct FsEvt
    {
        public byte Type;         // 1 作成 / 2 変更 / 3 削除 / 4 名前変更 / 5 通知の取りこぼし / 6 そのほかの監視エラー
        public string Path;
        public string OldPath;
        public string Root;
    }

    internal struct FileRec
    {
        public string Name;
        public long Size, MTime, CTime;
    }

    internal sealed class DirBatch
    {
        public int Kind;          // 0 フォルダ 1 つ分 / 1 監視フォルダの終わり / 2 スキャン全体の終わり
        public int Gen;
        public string Path;
        public string Root;
        public bool Failed;
        public string Error;
        public bool Program;
        public bool RootMissing;
        public List<FileRec> Files;
    }

    internal sealed class HashJob
    {
        public FileEntry Entry;
        public string Path;
        public long Size, MTime;
        public bool Full;
    }

    internal sealed class HashResult
    {
        public const int Ok = 0, Busy = 1, Gone = 2, Canceled = 3;
        public int Status;
        public string Error;
        public byte[] Quick, Full;
        public long Size;
        public uint Volume;
        public ulong FileIndex;
        public HashJob Job;
    }

    internal sealed class BusyException : Exception
    {
        public BusyException(string message) : base(message) { }
    }

    internal sealed class CanceledException : Exception { }

    internal sealed class BytesComparer : IEqualityComparer<byte[]>
    {
        public bool Equals(byte[] a, byte[] b) { return Util.BytesEqual(a, b); }
        public int GetHashCode(byte[] a) { return a == null || a.Length < 4 ? 0 : BitConverter.ToInt32(a, 0); }
    }

    // ------------------------------------------------------------------ ハッシュ計算

    internal static class Hasher
    {
        public const int Block = 65536;
        public const long Small = 3L * Block;   // これ以下のファイルは抜き取りをせず、最初から全体を読む
        public const int Probe = 0, Quick = 1, Full = 2;

        [ThreadStatic] private static byte[] buffer;
        private static Type cngType;
        private static bool cngChecked;

        private static HashAlgorithm NewSha()
        {
            // .NET Framework では SHA256.Create() が遅い実装になるため、あれば OS の実装を使う
            if (!cngChecked)
            {
                cngChecked = true;
                try { cngType = Type.GetType("System.Security.Cryptography.SHA256Cng, System.Core, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089", false); } catch { }
            }
            if (cngType != null)
            {
                try { return (HashAlgorithm)Activator.CreateInstance(cngType); } catch { cngType = null; }
            }
            return SHA256.Create();
        }

        private static int ReadAt(FileStream stream, long offset, byte[] target, int count)
        {
            stream.Position = offset;
            int total = 0;
            while (total < count)
            {
                int read = stream.Read(target, total, count - total);
                if (read <= 0) break;
                total += read;
            }
            return total;
        }

        // strict = true: ほかのプロセスが書き込み用に開いている間は失敗する（＝書き込みが終わったことの確認を兼ねる）
        // strict = false: ほかのアプリの邪魔をしない開き方（裏での計算用）
        public static HashResult Compute(string path, int mode, bool strict, Func<bool> canceled)
        {
            var result = new HashResult();
            FileStream stream;
            try
            {
                FileShare share = strict ? (FileShare.Read | FileShare.Delete) : (FileShare.ReadWrite | FileShare.Delete);
                stream = new FileStream(path, FileMode.Open, FileAccess.Read, share, 4096, mode == Full ? FileOptions.SequentialScan : FileOptions.RandomAccess);
            }
            catch (FileNotFoundException) { result.Status = HashResult.Gone; return result; }
            catch (DirectoryNotFoundException) { result.Status = HashResult.Gone; return result; }
            catch (Exception ex) { result.Status = HashResult.Busy; result.Error = ex.Message; return result; }

            try
            {
                using (stream)
                {
                    long size, mtime; uint volume; ulong index;
                    if (!Native.GetInfo(stream.SafeFileHandle, out size, out mtime, out volume, out index))
                    {
                        result.Status = HashResult.Busy; result.Error = "ファイルの情報を取得できません"; return result;
                    }
                    result.Size = size; result.Volume = volume; result.FileIndex = index;
                    if (mode == Probe) return result;

                    if (buffer == null) buffer = new byte[1 << 20];
                    if (size <= Small)
                    {
                        int length = ReadAt(stream, 0, buffer, (int)size);
                        if (length != size) { result.Status = HashResult.Busy; result.Error = "読み取り中にサイズが変化しました"; return result; }
                        using (HashAlgorithm sha = NewSha()) result.Full = sha.ComputeHash(buffer, 0, length);
                        result.Quick = new byte[16];
                        Array.Copy(result.Full, result.Quick, 16);
                    }
                    else
                    {
                        using (HashAlgorithm sha = NewSha())
                        {
                            long middle = (size / 2 - Block / 2) & ~4095L;
                            long[] offsets = new long[] { 0, middle, size - Block };
                            for (int i = 0; i < offsets.Length; i++)
                            {
                                if (ReadAt(stream, offsets[i], buffer, Block) != Block) { result.Status = HashResult.Busy; result.Error = "読み取り中にサイズが変化しました"; return result; }
                                sha.TransformBlock(buffer, 0, Block, null, 0);
                            }
                            byte[] sizeBytes = BitConverter.GetBytes(size);
                            sha.TransformFinalBlock(sizeBytes, 0, sizeBytes.Length);
                            result.Quick = new byte[16];
                            Array.Copy(sha.Hash, result.Quick, 16);
                        }
                        if (mode == Full)
                        {
                            using (HashAlgorithm sha = NewSha())
                            {
                                stream.Position = 0;
                                long total = 0;
                                while (true)
                                {
                                    if (canceled != null && canceled()) { result.Status = HashResult.Canceled; return result; }
                                    int read = stream.Read(buffer, 0, buffer.Length);
                                    if (read <= 0) break;
                                    sha.TransformBlock(buffer, 0, read, null, 0);
                                    total += read;
                                }
                                sha.TransformFinalBlock(buffer, 0, 0);
                                if (total != size) { result.Status = HashResult.Busy; result.Error = "読み取り中にサイズが変化しました"; return result; }
                                result.Full = sha.Hash;
                            }
                        }
                    }

                    long sizeAfter, mtimeAfter; uint v2; ulong i2;
                    if (!Native.GetInfo(stream.SafeFileHandle, out sizeAfter, out mtimeAfter, out v2, out i2) || sizeAfter != size || mtimeAfter != mtime)
                    {
                        result.Status = HashResult.Busy; result.Error = "読み取り中に内容が変化しました"; result.Quick = null; result.Full = null;
                    }
                    return result;
                }
            }
            catch (Exception ex)
            {
                result.Status = HashResult.Busy; result.Error = ex.Message; result.Quick = null; result.Full = null;
                return result;
            }
        }
    }

    // ------------------------------------------------------------------ エンジン

    public sealed class Engine
    {
        private const int MaxTries = 12;              // 使用中のファイルを確認し直す回数（間隔を伸ばしながら約 8 分ぶん）
        private const int NoticeBurst = 30;           // 1 分間にポップアップへ出す行数の上限（超えた分は件数だけ知らせる）
        private const int MaxPartnerLogLines = 10;
        private const int MaxSampleRows = 20;         // 「起動前からあったもの」を 1 件ずつ表示する上限
        private const int CacheMagic = 0x31434346;    // "FCC1"
        private const int CacheVersion = 2;
        private const int JournalMagic = 0x314A4346;  // "FCJ1"
        private const long JournalLimit = 8 * 1048576; // 追記がこれを超えたら、一覧全体を書き直して追記を空にする
        private const long Second = 10000000L;
        private const int SkipAttributes = 0x2 | 0x4 | 0x1000 | 0x40000 | 0x400000;   // 隠し / システム / まだ手元にないクラウド上のファイル
        private const int ReparsePoint = 0x400;

        // ---- 公開している部分（PowerShell 側から使う）
        public readonly ConcurrentQueue<Notice> Notices = new ConcurrentQueue<Notice>();
        public readonly ConcurrentQueue<DeleteRequest> DeleteResults = new ConcurrentQueue<DeleteRequest>();
        public string Status { get { return status; } }
        public bool InitialScanDone { get { return initialDone; } }
        public bool Settled { get { return settled; } }   // 確認待ち・計算待ちが残っていない
        public bool Idle { get { return idle; } }         // そのうえ、一覧の作り直しも済んでいる
        public int FileCount { get { return fileCount; } }
        public long HashCount { get { return Interlocked.Read(ref hashCount); } }   // 今回の起動中にハッシュを計算した回数
        public string SameNameReport { get { return sameNameCsv; } }
        public string DuplicateReport { get { return duplicateCsv; } }
        public string ProgramFolderReport { get { return programTxt; } }
        public bool IsAlive { get { return thread != null && thread.IsAlive; } }

        // ---- 設定
        private readonly Settings cfg;
        private readonly string[] roots;
        private readonly HashSet<string> rootSet = new HashSet<string>(Util.IC);
        private readonly PatternSet exclude, include, sameNameExclude, sameNameInclude, notProgram;
        private readonly bool trashNew, sameNameWarn, skipPrograms, fullVerify;
        private readonly bool scanOnce;  // フォルダ全体を読むのは最初の 1 回だけ（以後は保存した一覧 + 変更の通知で動く）
        private readonly int existing;   // 0 無視 / 1 一覧にする / 2 ごみ箱へ
        private readonly int maxCopies;
        private readonly long settleTicks, quietTicks, rescanTicks;
        private readonly string sameNameCsv, duplicateCsv, programTxt, genericCsv, cacheFile, journalFile;
        private readonly string settingsKey;   // 一覧に載る範囲を左右する設定。変わっていたら、保存した一覧は使わず読み直す

        // ---- スレッド間の受け渡し
        private volatile bool stop;
        private volatile bool rescanRequested;
        private volatile bool dumpRequested;
        private string[] dumpResult;
        private readonly ManualResetEvent dumpDone = new ManualResetEvent(false);
        private volatile bool initialDone;
        private volatile bool idle;
        private volatile bool settled;
        private volatile string status = "FolderChecker: 準備中";
        private volatile int fileCount;
        private long hashCount;
        private readonly AutoResetEvent wake = new AutoResetEvent(false);
        private readonly AutoResetEvent jobSignal = new AutoResetEvent(false);
        private readonly ConcurrentQueue<FsEvt> evQueue = new ConcurrentQueue<FsEvt>();
        private readonly ConcurrentQueue<DirBatch> batchQueue = new ConcurrentQueue<DirBatch>();
        private readonly ConcurrentQueue<HashJob> jobs = new ConcurrentQueue<HashJob>();
        private readonly ConcurrentQueue<HashResult> results = new ConcurrentQueue<HashResult>();
        private Thread thread, scanThread, hashThread;
        private readonly Func<bool> cancelCheck;

        // ---- 利用者が警告画面から頼んだ削除
        private readonly object deleteLock = new object();    // deleteQueue と deleteThread を守る
        private readonly Queue<DeleteRequest> deleteQueue = new Queue<DeleteRequest>();
        private Thread deleteThread;                          // 依頼があるときだけ動く
        private readonly object recycleLock = new object();   // ごみ箱への移動は、自動の分も含めて 1 個ずつ（組の両方を同時に動かさないため）
        private readonly ConcurrentQueue<KeyValuePair<string, long>> userDeleted = new ConcurrentQueue<KeyValuePair<string, long>>();   // パス, 作成日時

        // ---- 索引（エンジンのスレッドだけが触る）
        private readonly Dictionary<string, DirNode> dirs = new Dictionary<string, DirNode>(Util.IC);
        private readonly Dictionary<long, FileEntry> bySize = new Dictionary<long, FileEntry>();
        private readonly Dictionary<string, FileEntry> byName;   // 鍵は、番号「 (1)」を除いた名前（SameNameIgnoreCopyNumber のとき）
        private readonly StringComparer nameComparer;
        private readonly bool foldCopies;
        private readonly int maxFamily;
        private readonly List<FileEntry> nameMembers = new List<FileEntry>();
        private readonly List<int> nameBounds = new List<int>();
        private readonly HashSet<string> programRoots = new HashSet<string>(Util.IC);
        private readonly Dictionary<string, PendingItem> pending = new Dictionary<string, PendingItem>(Util.IC);
        private readonly Dictionary<string, long> newTrees = new Dictionary<string, long>(Util.IC);
        private readonly Dictionary<string, long[]> trashed = new Dictionary<string, long[]>(Util.IC);   // パス -> { 作成日時, 移動した時刻 }
        private readonly Dictionary<string, Dictionary<string, CacheRec>> cacheLookup = new Dictionary<string, Dictionary<string, CacheRec>>(Util.IC);
        private readonly Dictionary<string, FileSystemWatcher> watchers = new Dictionary<string, FileSystemWatcher>(Util.IC);
        private readonly Dictionary<string, bool> rootScanned = new Dictionary<string, bool>(Util.IC);
        private readonly HashSet<string> missingLogged = new HashSet<string>(Util.IC);
        private long nextPendingDue = long.MaxValue;
        private long checkStamp;   // 確認 1 回ごとに進む番号。ごみ箱へ送る判断には、同じ番号のときに読んだ内容しか使わない
        private long startTicks;   // 今回の起動時刻

        // ---- スキャン
        private bool scanActive;
        private int scanGen;
        private int scanQueued, scanRemoved, scanFailLogged;
        private readonly List<string> scanFailed = new List<string>();
        private readonly List<string> scanExisting = new List<string>();
        private readonly HashSet<string> rescanRoots = new HashSet<string>(Util.IC);   // 読み直しを頼まれた監視フォルダ
        private long rootRescanDue = long.MaxValue;
        private long nextRescan = long.MaxValue;     // 定期的な再スキャン（全部の監視フォルダ）
        private long nextWatcherCheck;
        private long trimDue = long.MaxValue;        // 読み込みや内容確認で一時的に増えたメモリを返す時刻
        private bool programListDirty;

        // ---- 保存した一覧と、変更の追記（Scan = 'Once'）
        private readonly HashSet<string> savedRoots = new HashSet<string>(Util.IC);   // 保存した一覧がそろっている監視フォルダ
        private readonly HashSet<string> restoredRoots = new HashSet<string>(Util.IC); // そのうち、今回の起動で一覧から戻したもの
        private readonly List<string> savedPrograms = new List<string>();
        private readonly Dictionary<string, int> savedPending = new Dictionary<string, int>(Util.IC);   // 確認の途中で終了したファイル
        private readonly List<string> savedTrees = new List<string>();
        private bool savedUsable;       // 保存した一覧をそのまま使える（Once で保存され、設定も変わっていない）
        private long snapshotId;        // cache.bin の通し番号。changes.bin はこの番号のものだけ当てはめる
        private bool snapshotDue;       // 近いうちに cache.bin を書き直す
        private bool journalOn;         // 変更を changes.bin に追記している
        private MemoryStream journalBuffer;
        private BinaryWriter journalWriter;
        private FileStream journalStream;
        private long journalBytes;
        private long lastJournalFlush;
        private bool journalPrograms, journalTrees;

        // ---- 裏でのハッシュ計算
        private readonly Queue<long> dirtyHigh = new Queue<long>();
        private readonly Queue<long> dirtyLow = new Queue<long>();
        private readonly HashSet<long> inDirty = new HashSet<long>();
        private readonly Dictionary<long, int> sizeOutstanding = new Dictionary<long, int>();
        private readonly List<FileEntry> failedEntries = new List<FileEntry>();
        private int jobCount;
        private int hashFailLogged;
        private bool backlogWasBusy;
        private readonly Queue<KeyValuePair<FileEntry, FileEntry>> trashTasks = new Queue<KeyValuePair<FileEntry, FileEntry>>();

        // ---- 一覧の作成と通知
        private long analysisDue = long.MaxValue;
        private long lastAnalysisEnd;
        private long lastAnalysisTicks;
        private bool firstAnalysisDone;
        private int deferredNameGroups, deferredDupGroups;
        private readonly List<Notice> deferredNameRows = new List<Notice>();
        private readonly List<Notice> deferredDupRows = new List<Notice>();
        private readonly HashSet<string> reportErrorLogged = new HashSet<string>(Util.IC);
        private long burstStart;
        private int burstCount, burstSuppressed;
        private bool cacheDirty;
        private long lastCacheSave;
        private readonly Dictionary<string, VolInfo> volCache = new Dictionary<string, VolInfo>(Util.IC);

        // ---- ログ
        private readonly object logLock = new object();
        private StreamWriter logWriter;
        private int logLines;

        // ---- 使い回す作業用リスト
        private readonly List<FileEntry> sizeCands = new List<FileEntry>();
        private readonly List<FileEntry> nameCands = new List<FileEntry>();
        private readonly List<FileEntry> conflicts = new List<FileEntry>();
        private readonly List<FileEntry> work = new List<FileEntry>();
        private readonly List<KeyValuePair<string, PendingItem>> dueList = new List<KeyValuePair<string, PendingItem>>();

        private sealed class VolInfo
        {
            public bool HasBin;
            public bool Nuke;
            public long MaxBytes;
            public long At;
        }

        public Engine(Settings settings)
        {
            cfg = settings;
            roots = settings.Folders;
            foreach (string root in roots) { rootSet.Add(root); rootScanned[root] = false; }

            var excludeItems = new List<string>(settings.Exclude ?? new string[0]);
            excludeItems.Add("*\\$RECYCLE.BIN\\*");
            excludeItems.Add("*\\System Volume Information\\*");
            // 自分が書き込むファイル（ログ・一覧・確認結果）は、監視フォルダの中に置かれていても対象にしない
            excludeItems.Add(settings.StateDir.TrimEnd('\\') + "\\*");
            excludeItems.Add(settings.ReportDir.TrimEnd('\\') + "\\*");
            excludeItems.Add(settings.LogFile);
            excludeItems.Add(settings.LogFile + ".old");
            exclude = new PatternSet(excludeItems);
            include = new PatternSet(settings.Include);
            sameNameExclude = new PatternSet(settings.SameNameExclude);
            sameNameInclude = new PatternSet(settings.SameNameInclude);
            notProgram = new PatternSet(AsPathPatterns(settings.NotProgramFolders));

            trashNew = string.Equals(settings.Action, "Trash", Util.ICmp);
            existing = string.Equals(settings.ExistingDuplicates, "Ignore", Util.ICmp) ? 0 : string.Equals(settings.ExistingDuplicates, "Trash", Util.ICmp) ? 2 : 1;
            fullVerify = existing == 2 || !string.Equals(settings.ExistingVerify, "Quick", Util.ICmp);
            sameNameWarn = string.Equals(settings.SameName, "Warn", Util.ICmp);
            skipPrograms = !string.Equals(settings.ProgramFolders, "Include", Util.ICmp);
            maxCopies = Math.Max(2, settings.SameNameMaxCopies);
            nameComparer = settings.SameNameIgnoreCase ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            byName = new Dictionary<string, FileEntry>(nameComparer);
            foldCopies = settings.SameNameIgnoreCopyNumber;
            maxFamily = Math.Max(2, settings.SameNameMaxNumbered);
            settleTicks = (long)(Math.Max(0, settings.SettleSeconds) * Second);
            quietTicks = (long)(Math.Max(settings.SettleSeconds, settings.FolderQuietSeconds) * Second);
            rescanTicks = (long)(Math.Max(0, settings.RescanMinutes) * 60 * Second);

            sameNameCsv = Path.Combine(settings.ReportDir, "SameName.csv");
            duplicateCsv = Path.Combine(settings.ReportDir, "Duplicates.csv");
            programTxt = Path.Combine(settings.ReportDir, "ProgramFolders.txt");
            genericCsv = Path.Combine(settings.ReportDir, "GenericNames.csv");
            cacheFile = Path.Combine(settings.StateDir, "cache.bin");
            journalFile = Path.Combine(settings.StateDir, "changes.bin");
            scanOnce = !string.Equals(settings.Scan, "EveryStart", Util.ICmp);
            string keyText = string.Join("\n", new string[]
            {
                settings.Recursive ? "R" : "-", skipPrograms ? "P" : "-", settings.MinSizeBytes.ToString(),
                "x:" + string.Join("|", settings.Exclude ?? new string[0]),
                "i:" + string.Join("|", settings.Include ?? new string[0]),
                "n:" + string.Join("|", settings.NotProgramFolders ?? new string[0])
            });
            using (SHA256 sha = SHA256.Create())
            {
                settingsKey = BitConverter.ToString(sha.ComputeHash(Encoding.Unicode.GetBytes(keyText))).Replace("-", "");
            }
            cancelCheck = delegate { return stop; };
        }

        // \ を含まない指定（フォルダ名だけ）は「どこにあってもその名前のフォルダ」として扱う
        private static List<string> AsPathPatterns(string[] items)
        {
            var list = new List<string>();
            if (items == null) return list;
            foreach (string item in items)
            {
                if (item == null) continue;
                string pattern = item.Trim().Replace('/', '\\').TrimEnd('\\');
                if (pattern.Length == 0) continue;
                list.Add(pattern.IndexOf('\\') >= 0 ? pattern : "*\\" + pattern);
            }
            return list;
        }

        public void Start()
        {
            thread = new Thread(Run);
            thread.IsBackground = true;
            thread.Name = "FolderChecker.Engine";
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
        }

        public void RequestStop()
        {
            stop = true;
            wake.Set();
            jobSignal.Set();
        }

        public void RequestRescan()
        {
            rescanRequested = true;
            wake.Set();
        }

        // 利用者が選んだファイルをごみ箱へ移動する。結果は DeleteResults に入る。
        // 大きなファイルの確認中でも待たせないよう、専用のスレッドで行う
        public void RequestDelete(string path, long size, long mtime, string partner)
        {
            var request = new DeleteRequest();
            request.Path = path; request.Size = size; request.MTime = mtime; request.Partner = partner;
            lock (deleteLock)
            {
                deleteQueue.Enqueue(request);
                if (deleteThread != null) return;
                deleteThread = new Thread(DeleteProc);
                deleteThread.IsBackground = true;
                deleteThread.Name = "FolderChecker.Delete";
                deleteThread.SetApartmentState(ApartmentState.STA);
                deleteThread.Start();
            }
        }

        public bool Join(int milliseconds)
        {
            return thread == null || thread.Join(milliseconds);
        }

        public void WriteLog(string message, string level)
        {
            Log(message, string.IsNullOrEmpty(level) ? "INFO" : level);
        }

        // 試験用: 索引の内容を文字列の一覧にして返す（エンジンのスレッドに頼み、済むまで待つ）
        public string[] DumpIndex(int timeoutMilliseconds)
        {
            dumpDone.Reset();
            dumpRequested = true;
            wake.Set();
            return dumpDone.WaitOne(timeoutMilliseconds) ? dumpResult : null;
        }

        private string[] BuildDump()
        {
            var lines = new List<string>();
            foreach (DirNode node in dirs.Values)
            {
                lines.Add("D|" + node.Path);
                foreach (FileEntry e in node.Files.Values)
                {
                    lines.Add(string.Join("|", new string[]
                    {
                        "F", e.FullPath, e.Size.ToString(), e.MTime.ToString(), e.CTime.ToString(), (e.Flags & (F.Persist | F.Name | F.Dup)).ToString(),
                        e.H == null || e.H.Quick == null ? "-" : BitConverter.ToString(e.H.Quick),
                        e.H == null || e.H.Full == null ? "-" : BitConverter.ToString(e.H.Full)
                    }));
                }
            }
            foreach (string dir in programRoots) lines.Add("P|" + dir);
            foreach (KeyValuePair<string, long[]> pair in trashed) lines.Add("T|" + pair.Key + "|" + pair.Value[0]);
            lines.Sort(StringComparer.Ordinal);
            return lines.ToArray();
        }

        private static long Now() { return DateTime.UtcNow.Ticks; }

        // ================================================================ メインのループ

        private void Run()
        {
            try
            {
                Directory.CreateDirectory(cfg.StateDir);
                Directory.CreateDirectory(cfg.ReportDir);
                OpenLog();
                Log(string.Format("FolderChecker を開始します（新しい重複: {0} / 起動前からの重複: {1} / 同名・内容違い: {2} / アプリのフォルダ: {3}）",
                    cfg.Action, cfg.ExistingDuplicates, cfg.SameName, cfg.ProgramFolders));
                foreach (string note in cfg.StartupNotes ?? new string[0]) Log(note, "WARN");
                startTicks = Now();
                LoadCache();
                foreach (string root in roots)
                {
                    if (Directory.Exists(root)) continue;
                    missingLogged.Add(root);
                    Log("フォルダが見つかりません（見つかり次第、監視を始めます）: " + root, "WARN");
                    Notify("お知らせ", "フォルダが見つかりません（見つかり次第、監視を始めます）", root, "");
                }

                // Scan = 'Once': 前回までに読み終えた監視フォルダは、保存した一覧から索引を作る（フォルダは読まない）
                if (savedUsable) RestoreSaved();

                // 先に監視を始めてからスキャンする（スキャン中に追加されたファイルを取りこぼさないため）
                UpdateWatchers(false);
                nextWatcherCheck = Now() + 60 * Second;
                hashThread = new Thread(HashProc);
                hashThread.IsBackground = true;
                hashThread.Name = "FolderChecker.Hash";
                hashThread.Start();
                lastCacheSave = Now();
                var targets = new List<string>();
                foreach (string root in roots) if (!rootScanned[root]) targets.Add(root);
                if (targets.Count > 0) StartScan(targets); else FinishInitial(false);

                while (!stop)
                {
                    bool queued = !evQueue.IsEmpty || !batchQueue.IsEmpty || !results.IsEmpty;
                    if (!queued) wake.WaitOne(nextPendingDue <= Now() ? 0 : 500);
                    if (stop) break;
                    try
                    {
                        LoopOnce();
                    }
                    catch (CanceledException) { }
                    catch (Exception ex)
                    {
                        Log("予期しないエラー: " + ex, "ERROR");
                        Thread.Sleep(1000);
                    }
                }
            }
            catch (Exception ex)
            {
                Log("続行できないエラー: " + ex, "ERROR");
                Notify("お知らせ", "エラーのため監視を停止しました（ログを確認してください）", ex.Message, "");
            }
            finally
            {
                Shutdown();
            }
        }

        private void LoopOnce()
        {
            DrainUserDeleted();
            DrainEvents();
            ProcessBatches();
            ApplyHashResults();
            ProcessNewTrees();
            ProcessPending();
            ProcessTrashTask();
            FeedBacklog();

            long now = Now();
            if (now >= nextWatcherCheck)
            {
                nextWatcherCheck = now + 60 * Second;
                UpdateWatchers(true);
            }
            if (!scanActive && initialDone)
            {
                if (rescanRequested || now >= nextRescan)
                {
                    // 利用者が頼んだ再スキャン、または定期的な再スキャン: すべての監視フォルダ
                    rescanRequested = false;
                    rescanRoots.Clear();
                    rootRescanDue = long.MaxValue;
                    StartScan(new List<string>(roots));
                }
                else if (rescanRoots.Count > 0 && now >= rootRescanDue)
                {
                    var targets = new List<string>(rescanRoots);
                    rescanRoots.Clear();
                    rootRescanDue = long.MaxValue;
                    StartScan(targets);
                }
            }
            if (dumpRequested)
            {
                dumpRequested = false;
                dumpResult = BuildDump();
                dumpDone.Set();
            }

            bool busy = BacklogLeft() > 0;
            if (backlogWasBusy && !busy && initialDone)
            {
                Log("起動前からあったファイルの内容確認が終わりました。");
                analysisDue = now;
                trimDue = now + 10 * Second;
            }
            backlogWasBusy = busy;
            settled = initialDone && !busy && !scanActive && pending.Count == 0 && newTrees.Count == 0 && evQueue.IsEmpty && batchQueue.IsEmpty && results.IsEmpty;
            idle = settled && analysisDue == long.MaxValue;

            if (initialDone && now >= analysisDue) RunAnalysis();
            if (burstSuppressed > 0 && now - burstStart > 60 * Second) FlushBurst();
            if (idle && now >= trimDue) { trimDue = long.MaxValue; TrimMemory(); }
            if (journalOn)
            {
                // ふだんは変わった分の追記だけ。追記が大きくなったら一覧全体を書き直す
                if (journalBytes > JournalLimit && !scanActive && now - lastCacheSave > 30 * Second) SaveCache();
                else if (now - lastJournalFlush > 2 * Second) FlushJournal();
            }
            else if (scanOnce && snapshotDue)
            {
                if (!scanActive && now - lastCacheSave > 30 * Second) SaveCache();
            }
            else if (cacheDirty && now - lastCacheSave > (busy ? 10 : 5) * 60 * Second) SaveCache();
            UpdateStatus();
        }

        // 一覧の読み込みや内容確認で一時的に使ったメモリを返す。
        // 常駐中はほとんどメモリを割り当てないので、放っておくといつまでも回収されない
        private static void TrimMemory()
        {
            try { System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce; } catch { }
            // PowerShell 7（.NET 7 以降）には、空いたメモリを Windows に返すところまで行う指定がある（3 = Aggressive）。
            // Windows PowerShell 5.1 ではこの指定が使えず例外になるので、詰め直しつきの回収に切り替える
            try { GC.Collect(GC.MaxGeneration, (GCCollectionMode)3, true, true); return; } catch { }
            try { GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true, true); } catch { }
        }

        private void UpdateStatus()
        {
            string text;
            if (!initialDone) text = string.Format("FolderChecker: 初回スキャン中（{0:N0} ファイル）", fileCount);
            else
            {
                text = string.Format("FolderChecker: 監視中（{0:N0} ファイル）", fileCount);
                int left = BacklogLeft();
                // 残りは「同じサイズのファイルの組」の数。1 組に何千個もあると減らない時間が続くので、確認した個数も添える
                if (left > 0) text += string.Format(" 内容確認 残り {0:N0} 組／済み {1:N0} 個", left, Interlocked.Read(ref hashCount));
                else if (scanActive) text += " 再スキャン中";
            }
            status = text;
        }

        private void Shutdown()
        {
            stop = true;
            jobSignal.Set();
            foreach (FileSystemWatcher watcher in new List<FileSystemWatcher>(watchers.Values))
            {
                try { watcher.EnableRaisingEvents = false; watcher.Dispose(); } catch { }
            }
            watchers.Clear();
            try { if (scanThread != null) scanThread.Join(3000); } catch { }
            try { if (hashThread != null) hashThread.Join(3000); } catch { }
            Thread deleting;
            lock (deleteLock) deleting = deleteThread;
            if (deleting != null) deleting.Join(10000);   // 頼まれた削除は終わらせてから終了する
            try
            {
                DrainUserDeleted();
                // 追記で足りているときは追記だけ（一覧全体の書き直しは、追記が大きくなったときに行う）
                if (journalOn && !snapshotDue) FlushJournal();
                if ((!journalOn || snapshotDue) && cacheDirty) SaveCache();
            }
            catch (Exception ex) { Log("状態を保存できませんでした: " + ex.Message, "WARN"); }
            try { if (journalStream != null) { journalStream.Dispose(); journalStream = null; } } catch { }
            Log("FolderChecker を終了します。");
            lock (logLock)
            {
                if (logWriter != null) { try { logWriter.Dispose(); } catch { } logWriter = null; }
            }
        }

        // ================================================================ ログと通知

        private void OpenLog()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(cfg.LogFile));
                if (File.Exists(cfg.LogFile) && new FileInfo(cfg.LogFile).Length > 5 * 1048576)
                {
                    string old = cfg.LogFile + ".old";
                    if (File.Exists(old)) File.Delete(old);
                    File.Move(cfg.LogFile, old);
                }
                var stream = new FileStream(cfg.LogFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                logWriter = new StreamWriter(stream, new UTF8Encoding(stream.Length == 0));
                logWriter.AutoFlush = true;
                logLines = 0;
            }
            catch { logWriter = null; }
        }

        private void Log(string message, string level = "INFO")
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " [" + level + "] " + message;
            lock (logLock)
            {
                if (logWriter != null)
                {
                    try
                    {
                        logWriter.WriteLine(line);
                        // 5 MB を超えたら 1 世代だけ残して切り替える
                        if (++logLines >= 2000)
                        {
                            logLines = 0;
                            if (logWriter.BaseStream.Length > 5 * 1048576)
                            {
                                logWriter.Dispose();
                                logWriter = null;
                                OpenLog();
                            }
                        }
                    }
                    catch { }
                }
                if (cfg.EchoConsole)
                {
                    try { Console.WriteLine(line); } catch { }
                }
            }
        }

        private void Notify(string kind, string target, string other, string note)
        {
            if (TakeNoticeSlot(kind)) Enqueue(kind, target, other, note);
        }

        private void NotifyPair(string kind, FileEntry target, FileEntry other, string note)
        {
            if (TakeNoticeSlot(kind)) Notices.Enqueue(PairNotice(kind, target, other, note));
        }

        private bool TakeNoticeSlot(string kind)
        {
            long now = Now();
            if (now - burstStart > 60 * Second)
            {
                FlushBurst();
                burstStart = now;
                burstCount = 0;
            }
            // 大量に続くときは件数だけにする（全件はログと一覧に残る）
            if (kind != "お知らせ" && burstCount >= NoticeBurst) { burstSuppressed++; return false; }
            burstCount++;
            return true;
        }

        // ファイルの組の知らせ。サイズとハッシュ値の比較結果も入れる
        private static Notice PairNotice(string kind, FileEntry target, FileEntry other, string note)
        {
            var notice = new Notice();
            notice.Time = DateTime.Now.ToString("HH:mm:ss");
            notice.Kind = kind; notice.Target = target.FullPath; notice.Other = other.FullPath; notice.Note = note ?? "";
            Describe(notice, target.Size, target.H == null ? null : target.H.Quick, target.H == null ? null : target.H.Full,
                other.Size, other.H == null ? null : other.H.Quick, other.H == null ? null : other.H.Full);
            return notice;
        }

        // 比べた結果をそのまま文章にする。確かめていないことは「未確認」と書き、一致とは書かない
        private static void Describe(Notice notice, long sizeA, byte[] quickA, byte[] fullA, long sizeB, byte[] quickB, byte[] fullB)
        {
            notice.TargetInfo = "サイズ: " + sizeA.ToString("N0") + " バイト";
            notice.OtherInfo = "サイズ: " + sizeB.ToString("N0") + " バイト";
            string hash;
            if (fullA != null && fullB != null)
            {
                notice.TargetInfo += "\nSHA-256: " + HexText(fullA);
                notice.OtherInfo += "\nSHA-256: " + HexText(fullB);
                hash = Util.BytesEqual(fullA, fullB) ? "一致（ファイル全体）" : "違う";
            }
            else if (sizeA != sizeB) hash = "計算不要（サイズが違えば中身も違う）";
            else if (quickA != null && quickB != null)
            {
                // 抜き取り（先頭・中央・末尾の 64 KB ずつ）だけのハッシュ値。違えば中身は必ず違うが、一致しても全体が同じとは限らない
                notice.TargetInfo += "\n抜き取りのハッシュ: " + HexText(quickA);
                notice.OtherInfo += "\n抜き取りのハッシュ: " + HexText(quickB);
                hash = Util.BytesEqual(quickA, quickB) ? "未確認（抜き取り部分は一致）" : "違う（抜き取り部分で判明）";
            }
            else hash = "未確認";
            notice.Compare = "サイズ: " + (sizeA == sizeB ? "一致" : "違う") + "\nSHA-256: " + hash;
        }

        private static string CompareLog(FileEntry a, FileEntry b)
        {
            Notice n = PairNotice("", a, b, "");
            return "  [対象 " + n.TargetInfo.Replace("\n", " ") + " / 相手 " + n.OtherInfo.Replace("\n", " ") + " / 比較 " + n.Compare.Replace("\n", " ") + "]";
        }

        private void Enqueue(string kind, string target, string other, string note)
        {
            var notice = new Notice();
            notice.Time = DateTime.Now.ToString("HH:mm:ss");
            notice.Kind = kind;
            notice.Target = target ?? "";
            notice.Other = other ?? "";
            notice.Note = note ?? "";
            Notices.Enqueue(notice);
        }

        private void FlushBurst()
        {
            if (burstSuppressed <= 0) return;
            Enqueue("お知らせ", string.Format("ほかに {0:N0} 件の通知を省略しました", burstSuppressed), "全件はログに記録しています", "");
            burstSuppressed = 0;
        }

        // ================================================================ フォルダの監視

        private void UpdateWatchers(bool rescanOnStart)
        {
            foreach (string root in roots)
            {
                if (watchers.ContainsKey(root)) continue;
                if (!Directory.Exists(root))
                {
                    // つながっていない間に何が変わったか分からないので、戻ってきたら「前からあるもの」として読み直す。
                    // Scan = 'Once' のときは読み直さず、手元の一覧のまま監視を再開する
                    if (!scanOnce) rootScanned[root] = false;
                    if (missingLogged.Add(root)) Log("フォルダが見えなくなりました（戻り次第、監視を再開します）: " + root, "WARN");
                    continue;
                }
                try
                {
                    StartWatcher(root);
                    missingLogged.Remove(root);
                    Log("監視を開始: " + root);
                    if (rescanOnStart && !rootScanned[root]) RequestRootRescan(root, 0);
                }
                catch (Exception ex)
                {
                    Log("監視を開始できません: " + root + " : " + ex.Message, "WARN");
                }
            }
        }

        private void StartWatcher(string root)
        {
            var watcher = new FileSystemWatcher(root);
            try
            {
                watcher.IncludeSubdirectories = cfg.Recursive;
                watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size;
                watcher.Created += delegate(object sender, FileSystemEventArgs e) { Post(1, e.FullPath, null, root); };
                watcher.Changed += delegate(object sender, FileSystemEventArgs e) { Post(2, e.FullPath, null, root); };
                watcher.Deleted += delegate(object sender, FileSystemEventArgs e) { Post(3, e.FullPath, null, root); };
                watcher.Renamed += delegate(object sender, RenamedEventArgs e) { Post(4, e.FullPath, e.OldFullPath, root); };
                watcher.Error += delegate(object sender, ErrorEventArgs e)
                {
                    Exception error = e.GetException();
                    Post((byte)(error is InternalBufferOverflowException ? 5 : 6), error == null ? "" : error.Message, null, root);
                };
                try
                {
                    watcher.InternalBufferSize = 262144;
                    watcher.EnableRaisingEvents = true;
                }
                catch
                {
                    watcher.InternalBufferSize = 65536;
                    watcher.EnableRaisingEvents = true;
                }
                watchers[root] = watcher;
            }
            catch
            {
                watcher.Dispose();
                throw;
            }
        }

        private void StopWatcher(string root)
        {
            FileSystemWatcher watcher;
            if (!watchers.TryGetValue(root, out watcher)) return;
            watchers.Remove(root);
            try { watcher.EnableRaisingEvents = false; } catch { }
            try { watcher.Dispose(); } catch { }
        }

        private void Post(byte type, string path, string oldPath, string root)
        {
            FsEvt e;
            e.Type = type; e.Path = path; e.OldPath = oldPath; e.Root = root;
            evQueue.Enqueue(e);
            wake.Set();
        }

        // 監視フォルダ 1 つだけを読み直す
        private void RequestRootRescan(string root, double seconds)
        {
            rescanRoots.Add(root);
            long time = Now() + (long)(seconds * Second);
            if (time < rootRescanDue) rootRescanDue = time;
        }

        // ================================================================ 変更の通知を処理する

        private void DrainEvents()
        {
            FsEvt e;
            int count = 0;
            while (evQueue.TryDequeue(out e))
            {
                try { HandleEvent(e); }
                catch (Exception ex) { Log("通知の処理でエラー: " + e.Path + " : " + ex.Message, "ERROR"); }
                if (++count >= 5000) break;
            }
        }

        private void HandleEvent(FsEvt e)
        {
            switch (e.Type)
            {
                case 5:
                case 6:
                    // 5: 通知の取りこぼし（一度に大量の変更があった）。何が変わったか分からないので、その監視フォルダだけ読み直す。
                    // 6: フォルダの消失など。戻ってきたら監視を張り直す（Scan = 'Once' のときは読み直さない）
                    if (!watchers.ContainsKey(e.Root)) return;
                    StopWatcher(e.Root);
                    nextWatcherCheck = 0;
                    if (e.Type == 5 || !scanOnce)
                    {
                        Log("監視でエラーが発生したため、このフォルダを読み直します: " + e.Root + " : " + e.Path, "WARN");
                        RequestRootRescan(e.Root, 10);
                    }
                    else Log("監視でエラーが発生したため、監視を張り直します: " + e.Root + " : " + e.Path, "WARN");
                    return;
                case 3: OnDeleted(e.Path); return;
                case 4:
                    if (string.IsNullOrEmpty(e.OldPath)) OnCreated(e.Path); else OnRenamed(e.OldPath, e.Path);
                    return;
                case 1: OnCreated(e.Path); return;
                case 2:
                    if (dirs.ContainsKey(e.Path) || IgnoreByLocation(e.Path)) return;
                    OnFileEvent(e.Path, false, null);
                    return;
            }
        }

        // アプリのフォルダの中、または「できたばかりのフォルダ」の中なら true（後者は静かになってからまとめて調べる）
        private bool IgnoreByLocation(string path)
        {
            string dir = Util.Parent(path);
            if (dir == null) return true;
            if (programRoots.Count > 0 && UnderProgramRoot(dir)) return true;
            if (newTrees.Count > 0)
            {
                string tree = FindNewTree(dir);
                if (tree != null) { newTrees[tree] = Now(); return true; }
            }
            return false;
        }

        private bool UnderProgramRoot(string dir)
        {
            for (string d = dir; d != null; d = Util.Parent(d))
            {
                if (programRoots.Contains(d)) return true;
                if (rootSet.Contains(d)) break;
            }
            return false;
        }

        private string FindNewTree(string dir)
        {
            for (string d = dir; d != null; d = Util.Parent(d))
            {
                if (newTrees.ContainsKey(d)) return d;
                if (rootSet.Contains(d)) break;
            }
            return null;
        }

        private void OnCreated(string path)
        {
            if (IgnoreByLocation(path)) return;
            if (Directory.Exists(path)) { OnDirAppeared(path); return; }
            OnFileEvent(path, true, null);
        }

        private void OnDirAppeared(string path)
        {
            // フォルダごと置かれた / 展開された。中身がそろうまで待ち、静かになってから全体を調べる
            if (!cfg.Recursive || rootSet.Contains(path) || exclude.MatchDir(path)) return;
            if (!newTrees.ContainsKey(path)) journalTrees = true;
            newTrees[path] = Now();
        }

        private void OnFileEvent(string path, bool created, FileEntry carry)
        {
            if (created && skipPrograms)
            {
                string name = Util.NameOf(path);
                if (Util.HasExtension(name, ".exe") || Util.HasExtension(name, ".dll"))
                {
                    string dir = Util.Parent(path);
                    if (dir != null && !rootSet.Contains(dir) && EvaluateProgramDir(dir)) return;
                }
            }
            QueuePending(path, settleTicks, created, Now(), carry);
        }

        private void OnDeleted(string path)
        {
            PendingRemove(path);
            FileEntry entry = Find(path);
            if (entry != null) { RemoveEntry(entry); RequestAnalysis(20); return; }
            if (dirs.ContainsKey(path)) { PurgeTree(path); RequestAnalysis(20); }
            if (programRoots.Remove(path)) ProgramsChanged();
            if (newTrees.Count > 0)
            {
                foreach (string tree in new List<string>(newTrees.Keys))
                {
                    if (Util.IsSameOrUnder(tree, path)) { newTrees.Remove(tree); journalTrees = true; }
                }
            }
        }

        private void OnRenamed(string oldPath, string newPath)
        {
            // フォルダの名前変更・移動: 中のファイルは同じものなので、索引を付け替えるだけにする（警告をやり直さない）
            if (dirs.ContainsKey(oldPath))
            {
                string newParent = Util.Parent(newPath);
                bool drop = newParent == null || UnderProgramRoot(newParent) || exclude.MatchDir(newPath) || !cfg.Recursive;
                if (drop) PurgeTree(oldPath); else MoveTree(oldPath, newPath);
                RequestAnalysis(20);
                return;
            }
            if (programRoots.Remove(oldPath))
            {
                if (!IgnoreByLocation(newPath) && Directory.Exists(newPath)) programRoots.Add(newPath);
                ProgramsChanged();
                return;
            }
            if (newTrees.Remove(oldPath))
            {
                journalTrees = true;
                if (!IgnoreByLocation(newPath)) OnDirAppeared(newPath);
                return;
            }

            PendingItem waiting;
            if (pending.TryGetValue(oldPath, out waiting)) PendingRemove(oldPath);
            FileEntry entry = Find(oldPath);
            if (entry != null) RemoveEntry(entry);
            if (IgnoreByLocation(newPath)) return;
            if (entry == null && waiting == null && Directory.Exists(newPath)) { OnDirAppeared(newPath); return; }

            // 索引にあったファイルの名前が変わっただけなら「新しく来たファイル」ではない（重複でもごみ箱へは送らない）。
            // 一時ファイルから正式な名前に変わった場合など、知らないファイルは新しく来たものとして確認する。
            bool known = entry != null && waiting == null;
            OnFileEvent(newPath, !known, known ? entry : (waiting != null ? waiting.Carry : null));
            if (waiting != null && !waiting.Created)
            {
                PendingItem item;
                if (pending.TryGetValue(newPath, out item)) item.Created = false;
            }
        }

        // ================================================================ アプリのフォルダ

        // .exe があり、同じ場所に .dll かサブフォルダがあるフォルダは「アプリやゲームの本体」とみなす。
        // 中のファイルは同じ内容のものが別のアプリにもあるのが普通で、動かすと壊れるため、丸ごと対象外にする。
        // ただし、ファイルが大量に置かれた保管用のフォルダに .exe が紛れているだけの場合は、アプリとはみなさない
        // （直下のファイルが 200 個を超える、または 1/3 以上が書庫・動画・電子書籍・音楽）。
        private const int ProgramMaxFiles = 200;

        private static readonly HashSet<string> ContentExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".zip", ".rar", ".7z", ".lzh", ".iso", ".tar", ".gz",
            ".mp4", ".mkv", ".avi", ".wmv", ".mov", ".flv", ".webm", ".mpg", ".mpeg", ".m4v", ".ts", ".3gp",
            ".pdf", ".epub", ".mobi", ".azw3", ".cbz", ".cbr",
            ".mp3", ".flac", ".m4a", ".aac"
        };

        private static bool IsContentFile(string name)
        {
            int dot = name.LastIndexOf('.');
            return dot > 0 && ContentExtensions.Contains(name.Substring(dot));
        }

        private static bool IsProgramDir(bool hasExe, bool hasDll, int subfolders, int files, int contentFiles)
        {
            if (!hasExe || !(hasDll || subfolders > 0)) return false;
            return files <= ProgramMaxFiles && contentFiles * 3 < files;
        }

        private bool EvaluateProgramDir(string dir)
        {
            if (programRoots.Contains(dir)) return true;
            if (notProgram.MatchDir(dir)) return false;
            bool hasExe = false, hasDll = false;
            int subfolders = 0, files = 0, contentFiles = 0;
            try
            {
                foreach (FileSystemInfo item in new DirectoryInfo(dir).EnumerateFileSystemInfos())
                {
                    if ((item.Attributes & FileAttributes.Directory) != 0) { subfolders++; continue; }
                    if (++files > ProgramMaxFiles) return false;
                    if (Util.HasExtension(item.Name, ".exe")) hasExe = true;
                    else if (Util.HasExtension(item.Name, ".dll")) hasDll = true;
                    else if (IsContentFile(item.Name)) contentFiles++;
                }
            }
            catch { return false; }
            if (!IsProgramDir(hasExe, hasDll, subfolders, files, contentFiles)) return false;
            MarkProgramRoot(dir, true);
            return true;
        }

        private void ProgramsChanged()
        {
            programListDirty = true;
            journalPrograms = true;
            if (scanOnce) cacheDirty = true;
        }

        private void MarkProgramRoot(string dir, bool announce)
        {
            if (!programRoots.Add(dir)) return;
            ProgramsChanged();
            PurgeTree(dir);
            if (!announce) return;
            Log("アプリのフォルダと判断したため対象外にします: " + dir);
            Notify("お知らせ", "アプリのフォルダと判断し、対象外にしました", dir, "");
            RequestAnalysis(20);
        }

        private void WriteProgramFolders()
        {
            programListDirty = false;
            var list = new List<string>(programRoots);
            list.Sort(Util.IC);
            WriteReport(programTxt, delegate(StreamWriter writer)
            {
                writer.WriteLine("# アプリやゲームの本体と判断して、重複・同名チェックの対象外にしているフォルダ（" + list.Count + " 個）");
                writer.WriteLine("# 判断の基準: .exe があり、同じ場所に .dll かサブフォルダがある（ファイルが大量に置かれた保管用のフォルダは除く）。");
                writer.WriteLine("# 対象に戻したいフォルダは、設定ファイルの NotProgramFolders に書いてください。");
                foreach (string dir in list) writer.WriteLine(dir);
            });
        }

        // ================================================================ 索引の操作

        private DirNode GetOrCreateDir(string path)
        {
            DirNode node;
            if (!dirs.TryGetValue(path, out node))
            {
                node = new DirNode();
                node.Path = path;
                node.Gen = scanGen;
                dirs[path] = node;
                if (journalOn) WriteText(J(5), path);
            }
            return node;
        }

        private FileEntry Find(string path)
        {
            string dir = Util.Parent(path);
            if (dir == null) return null;
            DirNode node;
            FileEntry entry;
            if (dirs.TryGetValue(dir, out node) && node.Files.TryGetValue(Util.NameOf(path), out entry)) return entry;
            return null;
        }

        private bool EligibleFile(string name, string fullPath, int attributes)
        {
            if ((attributes & SkipAttributes) != 0) return false;
            if (exclude.MatchFile(name, fullPath)) return false;
            if (!include.IsEmpty && !include.MatchFile(name, fullPath)) return false;
            if ((attributes & ReparsePoint) != 0 && Native.IsLink(fullPath)) return false;
            return true;
        }

        private bool NameEligible(string name, string fullPath)
        {
            if (!sameNameWarn) return false;
            if (cfg.SameNameSkipNumbered && Util.IsNumbered(name)) return false;
            if (sameNameExclude.MatchFile(name, fullPath)) return false;
            if (!sameNameInclude.IsEmpty && !sameNameInclude.MatchFile(name, fullPath)) return false;
            return true;
        }

        // ---- 「同じ名前」の決め方
        // byName には、番号「 (1)」を除いた名前ごとにファイルがつながっている（1 本の列）。
        // 次の両方を満たす列は、番号付き（資料 (1).pdf）も含めて全部を同じ名前として比べる（＝ひとまとめにする）。
        //   ・番号の付いていないファイル（資料.pdf）がある。番号は「同じ名前のファイルがすでにあった」から付いたものと考えられるため。
        //     番号付きしかなければ、第 1 巻・第 2 巻のような連番かもしれない
        //   ・全部で SameNameMaxNumbered 個以下。それより多いのは、番号を付けながら同じ名前で保存し続けているもの
        //     （番号なしの名前だけで SameNameMaxCopies 個を超える「ありふれた名前」も、まとめない）
        // どちらかを満たさない列は、これまでどおり、名前が完全に同じものどうしだけを SameNameMaxCopies 個まで比べる。

        private static string NameKey(FileEntry entry)
        {
            return (entry.Flags & F.CopyNumber) != 0 ? Util.StripCopyNumber(entry.Name) : entry.Name;
        }

        // head の列をひとまとめにするか。まだ索引に入れていないファイルがあれば、その個数と、番号なしかどうかを渡す
        private bool MergedFamily(FileEntry head, bool plainOutside, int outside)
        {
            if (!foldCopies) return false;
            int count = outside, plain = plainOutside ? outside : 0;
            for (FileEntry e = head; e != null; e = e.NextName)
            {
                if (++count > maxFamily) return false;
                if ((e.Flags & F.CopyNumber) == 0 && ++plain > maxCopies) return false;
            }
            return plain > 0;
        }

        // entry を同じ名前の相手と突き合わせるときの鍵（上の決め方に従う）
        private string MateKey(FileEntry entry)
        {
            if ((entry.Flags & F.CopyNumber) == 0) return entry.Name;
            string key = Util.StripCopyNumber(entry.Name);
            FileEntry head;
            return byName.TryGetValue(key, out head) && MergedFamily(head, false, 0) ? key : entry.Name;
        }

        // head の列を「同じ名前として比べる組」ごとに members へ並べ、組の終わりの位置を bounds に入れる。
        // 戻り値: 番号の付いていないファイルがあれば、その名前（なければ null）。merged: 列の全部をひとまとめにしたか
        private string CollectNameGroups(FileEntry head, List<FileEntry> members, List<int> bounds, out bool merged)
        {
            members.Clear();
            bounds.Clear();
            string plain = null;
            int plainCount = 0;
            for (FileEntry e = head; e != null; e = e.NextName)
            {
                members.Add(e);
                if ((e.Flags & F.CopyNumber) != 0) continue;
                plainCount++;
                if (plain == null) plain = e.Name;
            }
            merged = foldCopies && plain != null && members.Count <= maxFamily && plainCount <= maxCopies;
            if (merged || !foldCopies || members.Count < 2) { bounds.Add(members.Count); return plain; }
            StringComparer order = nameComparer;
            members.Sort(delegate(FileEntry a, FileEntry b) { return order.Compare(a.Name, b.Name); });
            for (int i = 1; i <= members.Count; i++)
            {
                if (i == members.Count || !order.Equals(members[i].Name, members[i - 1].Name)) bounds.Add(i);
            }
            return plain;
        }

        // entry.Dir / Name / Size などを埋めたものを索引に入れる
        private void Attach(FileEntry entry, bool nameTracked, bool dupTracked)
        {
            FileEntry old;
            if (entry.Dir.Files.TryGetValue(entry.Name, out old)) RemoveEntry(old);
            entry.Flags &= ~(F.Name | F.Dup | F.Dead | F.JobQueued | F.TrashQueued | F.CopyNumber);
            entry.NextSize = entry.PrevSize = entry.NextName = entry.PrevName = null;
            entry.Dir.Files[entry.Name] = entry;
            if (dupTracked)
            {
                entry.Flags |= F.Dup;
                FileEntry head;
                if (bySize.TryGetValue(entry.Size, out head)) { entry.NextSize = head; head.PrevSize = entry; }
                bySize[entry.Size] = entry;
            }
            if (nameTracked)
            {
                entry.Flags |= F.Name;
                string key = entry.Name;
                if (foldCopies)
                {
                    key = Util.StripCopyNumber(entry.Name);
                    if ((object)key != (object)entry.Name) entry.Flags |= F.CopyNumber;
                }
                FileEntry head;
                if (byName.TryGetValue(key, out head)) { entry.NextName = head; head.PrevName = entry; }
                byName[key] = entry;
            }
            fileCount++;
            if (scanOnce) cacheDirty = true;
            if (journalOn) JournalUpsert(entry);
            if (initialDone)
            {
                if (dupTracked) MarkSize(entry.Size, true);
                RequestAnalysis(20);
            }
        }

        private void RemoveEntry(FileEntry entry)
        {
            if (entry.IsDead) return;
            entry.Dir.Files.Remove(entry.Name);
            Unlink(entry);
            if (scanOnce || entry.H != null || (entry.Flags & F.Persist) != 0) cacheDirty = true;
            if (journalOn) { BinaryWriter w = J(2); WriteText(w, entry.Dir.Path); WriteText(w, entry.Name); }
            RequestAnalysis(20);
        }

        private void Unlink(FileEntry entry)
        {
            if ((entry.Flags & F.Dup) != 0)
            {
                if (entry.PrevSize != null) entry.PrevSize.NextSize = entry.NextSize;
                else if (entry.NextSize != null) bySize[entry.Size] = entry.NextSize;
                else bySize.Remove(entry.Size);
                if (entry.NextSize != null) entry.NextSize.PrevSize = entry.PrevSize;
            }
            if ((entry.Flags & F.Name) != 0)
            {
                if (entry.PrevName != null) entry.PrevName.NextName = entry.NextName;
                else
                {
                    string key = NameKey(entry);
                    byName.Remove(key);
                    if (entry.NextName != null) byName[key] = entry.NextName;
                }
                if (entry.NextName != null) entry.NextName.PrevName = entry.PrevName;
            }
            entry.NextSize = entry.PrevSize = entry.NextName = entry.PrevName = null;
            entry.Flags = (entry.Flags & ~(F.Name | F.Dup | F.CopyNumber)) | F.Dead;
            fileCount--;
        }

        private void RemoveNode(DirNode node)
        {
            foreach (FileEntry entry in node.Files.Values)
            {
                if (entry.H != null || (entry.Flags & F.Persist) != 0) cacheDirty = true;
                Unlink(entry);
            }
            node.Files.Clear();
            dirs.Remove(node.Path);
            if (scanOnce) cacheDirty = true;
            if (journalOn) WriteText(J(3), node.Path);
        }

        // path そのものと、その下にあるものをすべて索引から外す
        private void PurgeTree(string path)
        {
            var nodes = new List<DirNode>();
            foreach (DirNode node in dirs.Values) if (Util.IsSameOrUnder(node.Path, path)) nodes.Add(node);
            foreach (DirNode node in nodes) RemoveNode(node);
            if (pending.Count > 0)
            {
                var keys = new List<string>();
                foreach (string key in pending.Keys) if (Util.IsUnder(key, path)) keys.Add(key);
                foreach (string key in keys) PendingRemove(key);
            }
            if (newTrees.Count > 0)
            {
                foreach (string tree in new List<string>(newTrees.Keys)) if (Util.IsSameOrUnder(tree, path)) { newTrees.Remove(tree); journalTrees = true; }
            }
        }

        private void MoveTree(string oldPath, string newPath)
        {
            var nodes = new List<DirNode>();
            foreach (DirNode node in dirs.Values) if (Util.IsSameOrUnder(node.Path, oldPath)) nodes.Add(node);
            foreach (DirNode node in nodes) dirs.Remove(node.Path);
            foreach (DirNode node in nodes)
            {
                string moved = newPath + node.Path.Substring(oldPath.Length);
                DirNode clash;
                if (dirs.TryGetValue(moved, out clash)) RemoveNode(clash);
                node.Path = moved;
                dirs[moved] = node;
            }
            if (journalOn) { BinaryWriter w = J(4); WriteText(w, oldPath); WriteText(w, newPath); }
            if (pending.Count > 0)
            {
                var keys = new List<string>();
                foreach (string key in pending.Keys) if (Util.IsUnder(key, oldPath)) keys.Add(key);
                foreach (string key in keys)
                {
                    PendingItem item = pending[key];
                    PendingRemove(key);
                    string moved = newPath + key.Substring(oldPath.Length);
                    pending[moved] = item;
                    JournalPending(moved, item);
                }
            }
            if (programRoots.Count > 0)
            {
                foreach (string root in new List<string>(programRoots))
                {
                    if (!Util.IsUnder(root, oldPath)) continue;
                    programRoots.Remove(root);
                    programRoots.Add(newPath + root.Substring(oldPath.Length));
                    ProgramsChanged();
                }
            }
            cacheDirty = true;
        }

        private string RootOf(string path)
        {
            string best = null;
            foreach (string root in roots)
            {
                if (Util.IsSameOrUnder(path, root) && (best == null || root.Length > best.Length)) best = root;
            }
            return best;
        }

        private bool RootOnline(string path)
        {
            string root = RootOf(path);
            return root == null || Directory.Exists(root);
        }

        // ================================================================ スキャン

        // targets: 読む監視フォルダ（スキャン用のスレッドに渡すので、呼び出し側はもう触らないこと）
        private void StartScan(List<string> targets)
        {
            // スキャン中の変化は追記せず、終わったときに一覧全体を書き直す
            if (journalOn) { FlushJournal(); journalOn = false; }
            scanActive = true;
            scanGen++;
            scanQueued = scanRemoved = scanFailLogged = 0;
            scanFailed.Clear();
            scanExisting.Clear();
            nextRescan = long.MaxValue;
            if (initialDone) Log("フォルダを読み直します: " + string.Join(" / ", targets.ToArray()));
            scanThread = new Thread(ScanProc);
            scanThread.IsBackground = true;
            scanThread.Name = "FolderChecker.Scan";
            scanThread.Start(new KeyValuePair<int, List<string>>(scanGen, targets));
        }

        private void PostBatch(DirBatch batch)
        {
            while (batchQueue.Count > 400 && !stop) Thread.Sleep(5);
            batchQueue.Enqueue(batch);
            wake.Set();
        }

        private void ScanProc(object state)
        {
            var args = (KeyValuePair<int, List<string>>)state;
            int gen = args.Key;
            if (initialDone) Native.BeginBackgroundMode();   // 起動時以外の読み直しは、他の作業の邪魔をしない優先度で
            try
            {
                var subfolders = new List<string>();
                foreach (string root in args.Value)
                {
                    if (stop) return;
                    var done = new DirBatch();
                    done.Kind = 1; done.Gen = gen; done.Root = root;
                    if (!Directory.Exists(root)) { done.RootMissing = true; PostBatch(done); continue; }

                    var stack = new Stack<string>();
                    stack.Push(root);
                    while (stack.Count > 0)
                    {
                        if (stop) return;
                        string dir = stack.Pop();
                        subfolders.Clear();
                        DirBatch batch = EnumDir(dir, root, subfolders);
                        batch.Gen = gen;
                        PostBatch(batch);
                        for (int i = subfolders.Count - 1; i >= 0; i--) stack.Push(subfolders[i]);
                    }
                    PostBatch(done);
                }
            }
            catch (Exception ex)
            {
                Log("スキャン中にエラー: " + ex, "ERROR");
            }
            finally
            {
                var end = new DirBatch();
                end.Kind = 2; end.Gen = gen;
                batchQueue.Enqueue(end);
                wake.Set();
            }
        }

        // フォルダ 1 つ分を読む。リンク（ジャンクション等）と除外フォルダには入らない。
        private DirBatch EnumDir(string dir, string root, List<string> subfolders)
        {
            var batch = new DirBatch();
            batch.Path = dir; batch.Root = root; batch.Files = new List<FileRec>();
            bool hasExe = false, hasDll = false;
            int subCount = 0, fileCount = 0, contentCount = 0;
            try
            {
                foreach (FileSystemInfo item in new DirectoryInfo(dir).EnumerateFileSystemInfos())
                {
                    int attributes = (int)item.Attributes;
                    string full = Util.Combine(dir, item.Name);
                    if ((attributes & 0x10) != 0)
                    {
                        subCount++;
                        if (!cfg.Recursive) continue;
                        if ((attributes & ReparsePoint) != 0 && Native.IsLink(full)) continue;
                        if (exclude.MatchDir(full)) continue;
                        subfolders.Add(full);
                        continue;
                    }
                    string name = item.Name;
                    fileCount++;
                    if (Util.HasExtension(name, ".exe")) hasExe = true;
                    else if (Util.HasExtension(name, ".dll")) hasDll = true;
                    else if (hasExe || fileCount <= ProgramMaxFiles) { if (IsContentFile(name)) contentCount++; }
                    if (!EligibleFile(name, full, attributes)) continue;
                    FileRec rec;
                    try
                    {
                        var info = (FileInfo)item;
                        rec.Name = name;
                        rec.Size = info.Length;
                        rec.MTime = info.LastWriteTimeUtc.Ticks;
                        rec.CTime = info.CreationTimeUtc.Ticks;
                    }
                    catch { continue; }
                    batch.Files.Add(rec);
                }
            }
            catch (Exception ex)
            {
                batch.Failed = true;
                batch.Error = ex.Message;
                batch.Files.Clear();
                subfolders.Clear();
                return batch;
            }
            if (skipPrograms && !rootSet.Contains(dir) && IsProgramDir(hasExe, hasDll, subCount, fileCount, contentCount) && !notProgram.MatchDir(dir))
            {
                batch.Program = true;
                batch.Files.Clear();
                subfolders.Clear();
            }
            return batch;
        }

        private void ProcessBatches()
        {
            DirBatch batch;
            int count = 0;
            Stopwatch timer = Stopwatch.StartNew();
            while (batchQueue.TryDequeue(out batch))
            {
                if (batch.Gen != scanGen) continue;
                if (batch.Kind == 0)
                {
                    bool scanned;
                    rootScanned.TryGetValue(batch.Root, out scanned);
                    bool asExisting = !scanned || (scanExisting.Count > 0 && Util.AnySameOrUnder(scanExisting, batch.Path));
                    ApplyDirBatch(batch, asExisting, true);
                }
                else if (batch.Kind == 1) OnRootDone(batch);
                else OnScanDone();
                if (++count >= 2000 || timer.ElapsedMilliseconds > 200) break;
            }
        }

        // asExisting: 見つけた未登録のファイルを「前からあったもの」として登録する（重複でも動かさない）。
        //             false のときは「新しく来たもの」として確認待ちに入れる。
        private void ApplyDirBatch(DirBatch batch, bool asExisting, bool fromScanner)
        {
            if (batch.Failed)
            {
                if (fromScanner)
                {
                    scanFailed.Add(batch.Path);
                    if (++scanFailLogged <= 50) Log("フォルダを読めません: " + batch.Path + " : " + batch.Error, "WARN");
                }
                return;
            }
            if (batch.Program)
            {
                MarkProgramRoot(batch.Path, !fromScanner || initialDone);
                return;
            }
            if (fromScanner && programRoots.Remove(batch.Path))
            {
                // アプリ扱いではなくなったフォルダ。中身は前からあったものなので「新しく来たもの」にはしない
                scanExisting.Add(batch.Path);
                ProgramsChanged();
                asExisting = true;
            }

            DirNode node = GetOrCreateDir(batch.Path);
            node.Gen = scanGen;
            Dictionary<string, CacheRec> cached = null;
            if (cacheLookup.Count > 0) cacheLookup.TryGetValue(batch.Path, out cached);

            HashSet<string> seen = node.Files.Count > 0 ? new HashSet<string>(Util.IC) : null;
            List<FileRec> files = batch.Files;
            if (!asExisting && files.Count > 1) files.Sort(delegate(FileRec a, FileRec b) { return a.CTime.CompareTo(b.CTime); });
            for (int i = 0; i < files.Count; i++)
            {
                FileRec rec = files[i];
                if (seen != null) seen.Add(rec.Name);
                string path = Util.Combine(batch.Path, rec.Name);
                FileEntry entry;
                bool known = node.Files.TryGetValue(rec.Name, out entry);
                if (known && entry.Size == rec.Size && entry.MTime == rec.MTime) continue;
                if (pending.ContainsKey(path)) continue;   // すでに確認待ち

                bool nameTracked = NameEligible(rec.Name, path);
                bool dupTracked = rec.Size >= cfg.MinSizeBytes;
                if (!nameTracked && !dupTracked)
                {
                    if (known) RemoveEntry(entry);
                    continue;
                }
                // Scan = 'Once' の読み直しでは、今回の起動より前に作られたファイルは「前からあったもの」として扱う
                // （起動していない間に増えた分まで、新しく来たものとしてごみ箱へ送らないため）
                bool existingFile = asExisting || (scanOnce && fromScanner && rec.CTime < startTicks);
                if (!existingFile)
                {
                    // 通知を取りこぼしていた新しいファイル・変更されたファイル
                    QueuePending(path, 0, !known, rec.CTime, null);
                    scanQueued++;
                    continue;
                }

                int keep = 0;
                if (known)
                {
                    if (entry.CTime == rec.CTime) keep = entry.Flags & F.NameNotified;
                    RemoveEntry(entry);
                }
                var fresh = new FileEntry();
                fresh.Dir = node; fresh.Name = rec.Name; fresh.Size = rec.Size; fresh.MTime = rec.MTime; fresh.CTime = rec.CTime; fresh.Flags = keep;
                CacheRec c;
                if (!known && cached != null && cached.TryGetValue(rec.Name, out c))
                {
                    if (c.Size == rec.Size && c.MTime == rec.MTime) fresh.H = c.H;
                    if (c.CTime == rec.CTime) fresh.Flags |= c.Flags & F.Persist;
                }
                Attach(fresh, nameTracked, dupTracked);
            }

            if (seen != null)
            {
                var gone = new List<FileEntry>();
                foreach (FileEntry entry in node.Files.Values)
                {
                    if (!seen.Contains(entry.Name) && !pending.ContainsKey(entry.FullPath)) gone.Add(entry);
                }
                foreach (FileEntry entry in gone) { RemoveEntry(entry); scanRemoved++; }
            }
            if (cached != null) cacheLookup.Remove(batch.Path);
        }

        private void OnRootDone(DirBatch batch)
        {
            if (batch.RootMissing) { rootScanned[batch.Root] = false; return; }

            // 今回のスキャンで通らなかったフォルダ（消えた・対象外になった）を索引から外す。読めなかった場所は残す
            var stale = new List<DirNode>();
            foreach (DirNode node in dirs.Values)
            {
                if (node.Gen != scanGen && Util.IsSameOrUnder(node.Path, batch.Root) && !Util.AnySameOrUnder(scanFailed, node.Path)) stale.Add(node);
            }
            foreach (DirNode node in stale) { scanRemoved += node.Files.Count; RemoveNode(node); }
            if (cacheLookup.Count > 0)
            {
                var keys = new List<string>();
                foreach (string key in cacheLookup.Keys)
                {
                    if (Util.IsSameOrUnder(key, batch.Root) && !Util.AnySameOrUnder(scanFailed, key)) keys.Add(key);
                }
                foreach (string key in keys) { cacheLookup.Remove(key); cacheDirty = true; }
            }
            rootScanned[batch.Root] = true;
        }

        // 起動時の準備（スキャン、または保存した一覧の読み込み）が済んだ
        private void FinishInitial(bool scanned)
        {
            initialDone = true;
            trimDue = Now() + 10 * Second;
            if (scanned) Log(string.Format("初回スキャン完了: {0:N0} ファイル（アプリのフォルダ {1:N0} 個は対象外）", fileCount, programRoots.Count));
            else Log(string.Format("保存してある一覧を読み込みました: {0:N0} ファイル（フォルダの読み直しは行いません）", fileCount));
            SeedBacklog();
            analysisDue = Now();
            if (!scanned) WriteProgramFolders();

            // 前回、確認の途中で終了した分を確認し直す（保存した一覧から戻した監視フォルダの分だけ。
            // 読み直した監視フォルダの分は「前からあったもの」として登録済み）
            foreach (KeyValuePair<string, int> pair in savedPending) RequeueSaved(pair.Key, pair.Value);
            foreach (string tree in savedTrees)
            {
                string root = RootOf(tree);
                if (root != null && restoredRoots.Contains(root) && !IgnoreByLocation(tree)) OnDirAppeared(tree);
            }
            savedPending.Clear();
            savedTrees.Clear();

            // スキャンをしたときは、このあと一覧全体を保存してから追記を始める（OnScanDone）
            if (scanned || !scanOnce) return;
            journalOn = !snapshotDue;
            if (journalOn) foreach (KeyValuePair<string, PendingItem> pair in pending) JournalPending(pair.Key, pair.Value);
        }

        private void RequeueSaved(string path, int flags)
        {
            string root = RootOf(path);
            if (root == null || !restoredRoots.Contains(root) || IgnoreByLocation(path)) return;
            FileEntry carry = null;
            if ((flags & 2) != 0)
            {
                // 名前が変わっただけの既知のファイルだった（新しく来たものとしては扱わない）
                try
                {
                    var info = new FileInfo(path);
                    if (info.Exists) { carry = new FileEntry(); carry.Size = info.Length; carry.MTime = info.LastWriteTimeUtc.Ticks; }
                }
                catch { }
            }
            QueuePending(path, settleTicks, (flags & 1) != 0, Now(), carry);
        }

        private void OnScanDone()
        {
            scanActive = false;
            if (scanOnce) { snapshotDue = true; cacheDirty = true; }
            if (!initialDone) FinishInitial(true);
            else
            {
                if (scanQueued > 0 || scanRemoved > 0) Log(string.Format("再スキャン: 要確認 {0:N0} 件 / 一覧から削除 {1:N0} 件", scanQueued, scanRemoved));
                if (scanRemoved > 0) RequestAnalysis(20);
            }
            // 前回読めなかったファイルをもう一度試す
            foreach (FileEntry entry in failedEntries)
            {
                if (entry.IsDead) continue;
                entry.Flags &= ~(F.HashFailed | F.TrashFailed);
                if ((entry.Flags & F.Dup) != 0) MarkSize(entry.Size, false);
            }
            failedEntries.Clear();
            hashFailLogged = 0;
            WriteProgramFolders();
            if (rescanTicks > 0) nextRescan = Now() + rescanTicks;
        }

        // できたばかりのフォルダが静かになったら、まとめて調べる
        private void ProcessNewTrees()
        {
            if (newTrees.Count == 0 || !initialDone) return;
            long now = Now();
            List<string> ready = null;
            foreach (KeyValuePair<string, long> pair in newTrees)
            {
                if (now - pair.Value >= quietTicks) { if (ready == null) ready = new List<string>(); ready.Add(pair.Key); }
            }
            if (ready == null) return;
            foreach (string tree in ready)
            {
                newTrees.Remove(tree);
                journalTrees = true;
                string parent = Util.Parent(tree);
                if (parent == null || FindNewTree(parent) != null || UnderProgramRoot(parent)) continue;   // 外側のフォルダの確認に含まれる
                try { ScanTree(tree); }
                catch (Exception ex) { Log("フォルダの確認でエラー: " + tree + " : " + ex.Message, "ERROR"); }
            }
        }

        private void ScanTree(string top)
        {
            if (!Directory.Exists(top) || exclude.MatchDir(top)) return;
            try
            {
                if ((File.GetAttributes(top) & FileAttributes.ReparsePoint) != 0 && Native.IsLink(top)) return;
            }
            catch { return; }
            string root = RootOf(top);
            var subfolders = new List<string>();
            var stack = new Stack<string>();
            stack.Push(top);
            while (stack.Count > 0)
            {
                if (stop) throw new CanceledException();
                string dir = stack.Pop();
                subfolders.Clear();
                DirBatch batch = EnumDir(dir, root, subfolders);
                ApplyDirBatch(batch, false, false);
                for (int i = subfolders.Count - 1; i >= 0; i--) stack.Push(subfolders[i]);
            }
        }

        // ================================================================ 確認待ち

        private void QueuePending(string path, long delayTicks, bool created, long order, FileEntry carry)
        {
            long due = Now() + delayTicks;
            PendingItem item;
            if (pending.TryGetValue(path, out item))
            {
                bool changed = (created && !item.Created) || (carry != null && item.Carry == null);
                item.Due = due;
                item.Tries = 0;
                if (created) item.Created = true;
                if (carry != null) item.Carry = carry;
                if (changed) JournalPending(path, item);
            }
            else
            {
                item = new PendingItem();
                item.Due = due; item.Created = created; item.Order = order; item.Carry = carry;
                pending[path] = item;
                JournalPending(path, item);
            }
            if (due < nextPendingDue) nextPendingDue = due;
        }

        private void PendingRemove(string path)
        {
            if (pending.Remove(path)) JournalPendingDone(path);
        }

        private void ProcessPending()
        {
            if (!initialDone || pending.Count == 0) return;
            long now = Now();
            if (now < nextPendingDue) return;

            dueList.Clear();
            long next;
            foreach (KeyValuePair<string, PendingItem> pair in pending)
            {
                if (pair.Value.Due <= now) dueList.Add(pair);
            }
            // 古いものから確認する（＝同じ内容のものが同時に来たら、古い方が残る）
            dueList.Sort(delegate(KeyValuePair<string, PendingItem> a, KeyValuePair<string, PendingItem> b) { return a.Value.Order.CompareTo(b.Value.Order); });

            Stopwatch timer = Stopwatch.StartNew();
            int i = 0;
            for (; i < dueList.Count; i++)
            {
                if (stop) return;
                if (timer.ElapsedMilliseconds > 2000) break;   // 残りは次の周回で（通知の受け取りを止めないため）
                string path = dueList[i].Key;
                PendingItem item = dueList[i].Value;
                PendingItem current;
                if (!pending.TryGetValue(path, out current) || current != item) continue;
                pending.Remove(path);
                try
                {
                    CheckFile(path, item);
                }
                catch (CanceledException)
                {
                    pending[path] = item;
                    return;
                }
                catch (Exception ex)
                {
                    if (!(ex is BusyException || ex is IOException || ex is UnauthorizedAccessException))
                    {
                        Log("確認中にエラー: " + path + " : " + ex.Message, "ERROR");
                    }
                    else
                    {
                        item.Tries++;
                        if (item.Tries >= MaxTries) GiveUp(path, ex.Message);
                        else if (!pending.ContainsKey(path))
                        {
                            double wait = Math.Min(60, Math.Max(1, cfg.SettleSeconds) * Math.Pow(2, item.Tries));
                            item.Due = Now() + (long)(wait * Second);
                            pending[path] = item;
                        }
                    }
                }
                if (!pending.ContainsKey(path)) JournalPendingDone(path);   // 確認が済んだ（やり直し待ちに戻したときは残す）
            }
            // 確認の途中で新しく入った分も含めて、次に確認する時刻を決め直す
            next = long.MaxValue;
            foreach (PendingItem waiting in pending.Values) if (waiting.Due < next) next = waiting.Due;
            nextPendingDue = next;
        }

        private void GiveUp(string path, string reason)
        {
            Log("使用中のため重複を確認できませんでした（一覧には載せます）: " + path + " : " + reason, "WARN");
            Notify("お知らせ", "使用中のため重複を確認できませんでした", path, "");
            try
            {
                var info = new FileInfo(path);
                string dir = Util.Parent(path);
                if (!info.Exists || dir == null || UnderProgramRoot(dir) || !EligibleFile(info.Name, path, (int)info.Attributes)) return;
                bool nameTracked = NameEligible(info.Name, path);
                bool dupTracked = info.Length >= cfg.MinSizeBytes;
                if (!nameTracked && !dupTracked) return;
                var entry = new FileEntry();
                entry.Dir = GetOrCreateDir(dir); entry.Name = info.Name; entry.Size = info.Length;
                entry.MTime = info.LastWriteTimeUtc.Ticks; entry.CTime = info.CreationTimeUtc.Ticks;
                Attach(entry, nameTracked, dupTracked);
            }
            catch { }
        }

        // 比較相手が今も索引どおりの状態で存在するか確かめる
        private bool VerifyCand(FileEntry cand)
        {
            if (cand.IsDead) return false;
            string path = cand.FullPath;
            FileInfo info;
            try { info = new FileInfo(path); if (!info.Exists) info = null; }
            catch { return false; }
            if (info == null)
            {
                // ドライブが一時的に外れているだけなら索引には残す（戻ってきたとき「新しいファイル」扱いにしないため）
                if (RootOnline(path)) RemoveEntry(cand);
                return false;
            }
            if (info.Length != cand.Size || info.LastWriteTimeUtc.Ticks != cand.MTime)
            {
                QueuePending(path, 0, false, Now(), null);   // 知らない間に書き換わっていた → 改めて確認する
                return false;
            }
            return true;
        }

        private int ComputeFor(FileEntry entry, int mode, bool strict)
        {
            HashResult r = Hasher.Compute(entry.FullPath, mode, strict, cancelCheck);
            if (mode != Hasher.Probe) Interlocked.Increment(ref hashCount);
            if (r.Status != HashResult.Ok) return r.Status;
            if (r.Size != entry.Size) return HashResult.Busy;
            if (mode == Hasher.Probe) return HashResult.Ok;
            if (entry.H == null) entry.H = new HashData();
            entry.H.Volume = r.Volume;
            entry.H.FileIndex = r.FileIndex;
            if (r.Quick != null) entry.H.Quick = r.Quick;
            if (r.Full != null) { entry.H.Full = r.Full; entry.H.FreshStamp = strict ? checkStamp : 0; }
            Touch(entry);
            return HashResult.Ok;
        }

        private int EnsureQuick(FileEntry entry, bool strict)
        {
            if (entry.H != null && entry.H.Quick != null) return HashResult.Ok;
            return ComputeFor(entry, Hasher.Quick, strict);
        }

        // strict = true のときは、以前に計算したハッシュ（保存してあったものも、少し前に計算したものも）を信用せず、
        // この確認の中で必ずファイル全体を読み直す
        private int EnsureFull(FileEntry entry, bool strict)
        {
            if (entry.H != null && entry.H.Full != null && (!strict || entry.H.FreshStamp == checkStamp)) return HashResult.Ok;
            return ComputeFor(entry, Hasher.Full, strict);
        }

        // ハードリンクや別名のパスで同じ実体を指している（片方を消しても実体が減るだけなので重複扱いしない）
        private static bool SameFile(FileEntry a, FileEntry b)
        {
            return a.H != null && b.H != null && a.H.FileIndex != 0 && a.H.FileIndex == b.H.FileIndex && a.H.Volume == b.H.Volume;
        }

        private void CheckFile(string path, PendingItem item)
        {
            checkStamp++;
            string dirPath = Util.Parent(path);
            FileEntry known = Find(path);
            var info = new FileInfo(path);
            if (dirPath == null || !info.Exists)
            {
                if (known != null && RootOnline(path)) RemoveEntry(known);
                return;
            }
            string name = info.Name;
            if (UnderProgramRoot(dirPath) || !EligibleFile(name, path, (int)info.Attributes))
            {
                if (known != null) RemoveEntry(known);
                return;
            }
            long size = info.Length, mtime = info.LastWriteTimeUtc.Ticks, ctime = info.CreationTimeUtc.Ticks;
            bool nameTracked = NameEligible(name, path);
            bool dupTracked = size >= cfg.MinSizeBytes;
            if (!nameTracked && !dupTracked)
            {
                if (known != null) RemoveEntry(known);
                return;
            }
            var p = new FileEntry();
            p.Dir = GetOrCreateDir(dirPath); p.Name = name; p.Size = size; p.MTime = mtime; p.CTime = ctime;

            // 名前が変わっただけの既知のファイル: 内容は同じなので、ハッシュなどを引き継いで登録し直すだけ
            // （「新しく来たファイル」ではないので、重複していてもごみ箱へは送らない）
            if (!item.Created && item.Carry != null && item.Carry.Size == size && item.Carry.MTime == mtime)
            {
                if (known != null) RemoveEntry(known);
                p.H = item.Carry.H;
                p.Flags = item.Carry.Flags & (F.DupNotified | F.Restored);
                Attach(p, nameTracked, dupTracked);
                RequestAnalysis(3);
                return;
            }
            if (known != null && !item.Created && known.Size == size && known.MTime == mtime) return;   // 変わっていない

            if (known != null)
            {
                p.Flags = known.Flags & F.NameNotified;   // 保存し直すたびに同じ警告を出さない
                if (known.Size == size && known.MTime == mtime)
                {
                    p.Flags |= known.Flags & (F.Restored | F.DupNotified);
                    p.H = known.H;
                }
                RemoveEntry(known);
            }

            // 比較する相手を集める
            sizeCands.Clear();
            nameCands.Clear();
            FileEntry head;
            if (dupTracked && bySize.TryGetValue(size, out head))
            {
                for (FileEntry e = head; e != null; e = e.NextSize) sizeCands.Add(e);
            }
            string nameKey = nameTracked && foldCopies ? Util.StripCopyNumber(name) : name;
            if (nameTracked && byName.TryGetValue(nameKey, out head))
            {
                // 番号「 (1)」違いの名前も相手にするかどうかは、「同じ名前」の決め方に従う
                bool merged = MergedFamily(head, (object)nameKey == (object)name, 1);
                for (FileEntry e = head; e != null; e = e.NextName)
                {
                    if (!merged && !nameComparer.Equals(e.Name, name)) continue;
                    nameCands.Add(e);
                    if (!merged && nameCands.Count + 1 > maxCopies) { nameCands.Clear(); break; }   // ありふれた名前は同名チェックをしない
                }
            }
            bool needQuick = sizeCands.Count > 0;
            for (int i = 0; !needQuick && i < nameCands.Count; i++) needQuick = nameCands[i].Size == size;

            // 書き込みが終わっているか確かめる（＋ 必要なら目印を計算する）
            int status = ComputeFor(p, needQuick && (p.H == null || p.H.Quick == null) ? Hasher.Quick : Hasher.Probe, true);
            if (status == HashResult.Gone) return;
            if (status == HashResult.Canceled) throw new CanceledException();
            if (status != HashResult.Ok) throw new BusyException("使用中、または書き込み中です");

            // 内容が同じファイルを探す
            FileEntry dup = null;
            bool blocked = false;
            for (int i = 0; i < sizeCands.Count; i++)
            {
                FileEntry cand = sizeCands[i];
                if (!VerifyCand(cand)) continue;
                status = EnsureQuick(cand, false);
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status == HashResult.Gone) { if (RootOnline(cand.FullPath)) RemoveEntry(cand); continue; }
                if (status != HashResult.Ok) { blocked = true; continue; }
                if (!Util.BytesEqual(cand.H.Quick, p.H.Quick)) continue;

                status = EnsureFull(p, true);
                if (status == HashResult.Gone) return;
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status != HashResult.Ok) throw new BusyException("使用中、または書き込み中です");
                status = EnsureFull(cand, true);
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status == HashResult.Gone) { if (RootOnline(cand.FullPath)) RemoveEntry(cand); continue; }
                if (status != HashResult.Ok) { blocked = true; continue; }
                if (!Util.BytesEqual(cand.H.Full, p.H.Full)) continue;
                if (SameFile(p, cand)) continue;
                dup = cand;
                break;
            }
            if (dup == null && blocked) throw new BusyException("比較相手のファイルが使用中です");

            // 名前が同じで内容が違うファイルを探す（相手が使用中で比べられないものは、あとの一覧作成に任せる）
            conflicts.Clear();
            for (int i = 0; i < nameCands.Count; i++)
            {
                FileEntry cand = nameCands[i];
                if (cand == dup || !VerifyCand(cand)) continue;
                if (cand.Size != size) { conflicts.Add(cand); continue; }
                status = EnsureQuick(cand, false);
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status != HashResult.Ok) continue;
                if (!Util.BytesEqual(cand.H.Quick, p.H.Quick)) { conflicts.Add(cand); continue; }
                status = EnsureFull(p, true);
                if (status == HashResult.Gone) return;
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status != HashResult.Ok) throw new BusyException("使用中、または書き込み中です");
                status = EnsureFull(cand, false);
                if (status == HashResult.Canceled) throw new CanceledException();
                if (status != HashResult.Ok) continue;
                if (!Util.BytesEqual(cand.H.Full, p.H.Full)) conflicts.Add(cand);
            }
            // 重複の片付けを止めるのは、名前がまったく同じで内容が違うファイルがあるときだけ。
            // 番号「 (1)」違いの名前は内容が違うのがふつうなので、同じ内容のものが届いたら重複として片付ける
            bool exactConflict = false;
            for (int i = 0; i < conflicts.Count && !exactConflict; i++) exactConflict = nameComparer.Equals(conflicts[i].Name, name);

            bool recycled = false;
            if (dup != null)
            {
                // 自分がごみ箱へ移動したファイルが同じ場所に戻ってきた（作成日時も同じ）＝利用者が「元に戻す」で復元した。
                // 意図して残したものなので、もう一度ごみ箱へ送ることはしない。
                long[] record;
                if ((p.Flags & F.Restored) == 0 && trashed.TryGetValue(path, out record) && record[0] == ctime)
                {
                    p.Flags |= F.Restored;
                    Log("ごみ箱から戻されたファイルのため、重複のまま残します: " + path);
                }
                string dupPath = dup.FullPath;
                if ((p.Flags & F.Restored) != 0)
                {
                    p.Flags |= F.DupNotified;
                }
                else if (exactConflict)
                {
                    // 重複だが、同じ名前で内容が違うファイルもある。どれを残すかは利用者が決めることなので動かさない
                    Log("重複を検出（同じ名前で内容が違うファイルがあるため移動なし）: " + path + "  <=>  " + dupPath + "  " + ProofLog(p));
                    NotifyPair("警告のみ", p, dup, "同名・内容違いがあるため移動なし");
                    p.Flags |= F.DupNotified;
                    dup.Flags |= F.DupNotified; Touch(dup);
                }
                else if (!trashNew)
                {
                    Log("重複を検出（移動なし）: " + path + "  <=>  " + dupPath + "  " + ProofLog(p));
                    NotifyPair("警告のみ", p, dup, "");
                    p.Flags |= F.DupNotified;
                    dup.Flags |= F.DupNotified; Touch(dup);
                }
                else
                {
                    recycled = TryRecycle(p, dup, false);
                    if (!recycled) { p.Flags |= F.DupNotified; dup.Flags |= F.DupNotified; Touch(dup); }
                }
            }
            if (recycled) return;

            Attach(p, nameTracked, dupTracked);
            if (conflicts.Count > 0) NotifySameName(p, conflicts);
        }

        private bool StillSame(FileEntry entry)
        {
            try
            {
                var info = new FileInfo(entry.FullPath);
                return info.Exists && info.Length == entry.Size && info.LastWriteTimeUtc.Ticks == entry.MTime;
            }
            catch { return false; }
        }

        private VolInfo GetVolInfo(string root)
        {
            lock (volCache) return ReadVolInfo(root);   // 削除用のスレッドからも使う
        }

        private VolInfo ReadVolInfo(string root)
        {
            VolInfo v;
            long now = Now();
            if (volCache.TryGetValue(root, out v) && now - v.At < 300 * Second) return v;
            v = new VolInfo();
            v.At = now;
            try
            {
                // ネットワーク ドライブや USB メモリにはごみ箱がなく、「ごみ箱へ移動」が完全削除になってしまう
                var drive = new DriveInfo(root);
                v.HasBin = drive.DriveType == DriveType.Fixed;
                if (v.HasBin)
                {
                    v.MaxBytes = drive.TotalSize / 20;   // 設定が見つからないときは控えめに見積もる
                    string guid = Native.VolumeGuid(root);
                    if (guid != null)
                    {
                        using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume\\" + guid))
                        {
                            if (key != null)
                            {
                                object capacity = key.GetValue("MaxCapacity");
                                if (capacity is int) v.MaxBytes = (long)(uint)(int)capacity * 1048576L;
                                object nuke = key.GetValue("NukeOnDelete");
                                if (nuke is int && (int)nuke != 0) v.Nuke = true;
                            }
                        }
                    }
                    foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                    {
                        using (RegistryKey key = hive.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"))
                        {
                            if (key == null) continue;
                            object policy = key.GetValue("NoRecycleFiles");
                            if (policy is int && (int)policy != 0) v.Nuke = true;
                        }
                    }
                }
            }
            catch { v.HasBin = false; }
            if (cfg.RecycleLimitOverride > 0) v.MaxBytes = cfg.RecycleLimitOverride;
            volCache[root] = v;
            return v;
        }

        // ごみ箱へ安全に入れられないときは、その理由を返す（入れられるなら null）
        private string RecycleBlockReason(string path, long size)
        {
            if (path.StartsWith("\\\\", StringComparison.Ordinal)) return "ごみ箱のないドライブ";
            if (path.Length >= 260) return "パスが長すぎてごみ箱に入れられない";
            string root;
            try { root = Path.GetPathRoot(path); } catch { return "ごみ箱のないドライブ"; }
            if (string.IsNullOrEmpty(root)) return "ごみ箱のないドライブ";
            VolInfo v = GetVolInfo(root);
            if (!v.HasBin) return "ごみ箱のないドライブ";
            if (v.Nuke) return "ごみ箱を使わない設定のドライブ";
            if (size > v.MaxBytes) return "ごみ箱の容量より大きい";   // そのまま削除すると完全に消えてしまう
            return null;
        }

        // 戻り値: ごみ箱へ移動したら true（target は索引に入れない / 外すこと）
        private bool TryRecycle(FileEntry target, FileEntry keep, bool wasExisting)
        {
            string path = target.FullPath, keepPath = keep.FullPath;
            string reason = RecycleBlockReason(path, target.Size);
            if (reason != null)
            {
                Log("重複を検出（" + reason + "ため移動なし）: " + path + "  <=>  " + keepPath, "WARN");
                NotifyPair("警告のみ", target, keep, reason + "ため移動なし");
                return false;
            }
            int code;
            lock (recycleLock)
            {
                // 残す方が直前に（利用者の操作で）消えていないことまで確かめてから動かす
                if (!StillSame(target)) throw new BusyException("確認中に内容が変化しました");
                if (!StillSame(keep)) { QueuePending(keepPath, 0, false, Now(), null); throw new BusyException("比較相手の内容が変化しました"); }
                code = Native.Recycle(path);
            }
            if (code != 0 || File.Exists(path))
            {
                Log("ごみ箱へ移動できませんでした（コード " + code + "）: " + path, "ERROR");
                NotifyPair("移動失敗", target, keep, "");
                return false;
            }
            RecordTrashed(path, target.CTime);
            Log((wasExisting ? "起動前からあった重複をごみ箱へ移動: " : "重複をごみ箱へ移動: ") + path + "  （同じ内容: " + keepPath + "）  " + ProofLog(target));
            // 両方のファイル全体の SHA-256 が一致して移動したものは、警告画面を出さない（ログにだけ証拠つきで残す）
            return true;
        }

        // 何を確かめて重複と判断したか（ログ用）。両方のファイル全体を読んで一致したものにだけ使う
        private static string ProofLog(FileEntry entry)
        {
            return "[全体一致・" + entry.Size.ToString("N0") + " バイト・SHA-256 " + HexText(entry.H == null ? null : entry.H.Full) + "]";
        }

        private static string HexText(byte[] hash)
        {
            return hash == null ? "" : BitConverter.ToString(hash).Replace("-", "");
        }

        // ごみ箱へ移動したことを覚えておく（「元に戻す」で戻ってきたファイルを、また自動で動かさないため）
        private void RecordTrashed(string path, long ctime)
        {
            long now = Now();
            trashed[path] = new long[] { ctime, now };
            cacheDirty = true;
            if (journalOn) { BinaryWriter w = J(7); WriteText(w, path); w.Write(ctime); w.Write(now); }
        }

        // ---- 利用者が警告画面から頼んだ削除

        private void DeleteProc()
        {
            for (; ; )
            {
                DeleteRequest request;
                lock (deleteLock)
                {
                    if (deleteQueue.Count == 0) { deleteThread = null; return; }
                    request = deleteQueue.Dequeue();
                }
                string proof = "";
                try { request.Error = DeleteForUser(request, out proof); }
                catch (Exception ex) { request.Error = ex.Message; }
                if (request.Error == null) Log("警告画面からの操作でごみ箱へ移動: " + request.Path + proof);
                else Log("警告画面から頼まれた削除ができませんでした（" + request.Error + "）: " + request.Path, "WARN");
                DeleteResults.Enqueue(request);
            }
        }

        // 戻り値: できなかった理由（できたら null）
        private string DeleteForUser(DeleteRequest request, out string proof)
        {
            proof = "";
            int code = 0;
            FileInfo partner = null;
            if (!string.IsNullOrEmpty(request.Partner))
            {
                // 重複として消すときは、以前の判定に頼らず、その場で両方のファイル全体を読んで確かめる
                partner = new FileInfo(request.Partner);
                if (!partner.Exists) return "残す方のファイルが見つかりません";
                if (partner.Length != request.Size) return "中身が相手と違います（重複ではありません）";
                HashResult a = Hasher.Compute(request.Path, Hasher.Full, true, cancelCheck);
                HashResult b = a.Status == HashResult.Ok ? Hasher.Compute(request.Partner, Hasher.Full, true, cancelCheck) : a;
                if (a.Status == HashResult.Canceled || b.Status == HashResult.Canceled) return "終了したため中止しました";
                if (a.Status != HashResult.Ok || b.Status != HashResult.Ok) return "使用中などの理由で、相手と同じ内容か確かめられません";
                request.Compared = new Notice();
                Describe(request.Compared, a.Size, a.Quick, a.Full, b.Size, b.Quick, b.Full);
                if (a.Size != b.Size || !Util.BytesEqual(a.Full, b.Full)) return "中身が相手と違います（重複ではありません）";
                if (a.FileIndex != 0 && a.FileIndex == b.FileIndex && a.Volume == b.Volume) return "相手と同じ実体のファイルです（ハードリンク）";
                proof = "  （同じ内容: " + request.Partner + "）  [全体一致・" + a.Size.ToString("N0") + " バイト・SHA-256 " + HexText(a.Full) + "]";
            }
            for (int attempt = 0; attempt < 8; attempt++)
            {
                if (attempt > 0) Thread.Sleep(500);
                lock (recycleLock)
                {
                    var info = new FileInfo(request.Path);
                    if (!info.Exists) return "ファイルが見つかりません";
                    if (info.Length != request.Size || info.LastWriteTimeUtc.Ticks != request.MTime) return "確認した後に内容が変わりました";
                    if (partner != null)
                    {
                        // 読み比べている間に、残す方が消えたり書き換わったりしていないこと
                        var still = new FileInfo(request.Partner);
                        if (!still.Exists || still.Length != partner.Length || still.LastWriteTimeUtc.Ticks != partner.LastWriteTimeUtc.Ticks) return "確認中に相手のファイルが変わりました";
                    }
                    string reason = RecycleBlockReason(request.Path, info.Length);
                    if (reason != null) return reason + "ため";
                    long ctime = info.CreationTimeUtc.Ticks;
                    code = Native.Recycle(request.Path);
                    if (code == 0 && !File.Exists(request.Path))
                    {
                        userDeleted.Enqueue(new KeyValuePair<string, long>(request.Path, ctime));
                        wake.Set();
                        return null;
                    }
                }
                if (code != 32) break;   // 32 = ほかのアプリが使用中。すぐ空くことがあるので少しだけ待つ
            }
            if (code == 32) return "ほかのアプリが使用中です";
            if (code == 5 || code == 0x78) return "アクセスが許可されていません";
            if (code == 1223) return "取り消されました";
            return "Windows のエラー コード " + code;
        }

        private void DrainUserDeleted()
        {
            KeyValuePair<string, long> item;
            while (userDeleted.TryDequeue(out item))
            {
                RecordTrashed(item.Key, item.Value);
                FileEntry entry = Find(item.Key);
                if (entry != null && !File.Exists(item.Key)) RemoveEntry(entry);
            }
        }

        private void NotifySameName(FileEntry entry, List<FileEntry> partners)
        {
            // 知らせ済みの組み合わせしかないときは何もしない（同じファイルを保存し直すたびに警告しないため）
            bool isNew = (entry.Flags & F.NameNotified) == 0;
            for (int i = 0; i < partners.Count; i++) if ((partners[i].Flags & F.NameNotified) == 0) isNew = true;
            if ((entry.Flags & F.NameNotified) == 0) { entry.Flags |= F.NameNotified; Touch(entry); }
            for (int i = 0; i < partners.Count; i++)
            {
                if ((partners[i].Flags & F.NameNotified) == 0) { partners[i].Flags |= F.NameNotified; Touch(partners[i]); }
            }
            if (!isNew) return;

            partners.Sort(delegate(FileEntry a, FileEntry b) { return b.MTime.CompareTo(a.MTime); });
            string path = entry.FullPath;
            int shown = 0;
            for (; shown < partners.Count && shown < MaxPartnerLogLines; shown++)
            {
                Log("同じ名前で内容が違うファイル（移動なし）: " + path + "  <=>  " + partners[shown].FullPath + CompareLog(entry, partners[shown]));
            }
            if (partners.Count > shown) Log("同じ名前で内容が違うファイル（移動なし）: " + path + "  <=>  ほかに " + (partners.Count - shown) + " 件（省略）");
            NotifyPair("同名・内容違い", entry, partners[0], partners.Count > 1 ? "ほか " + (partners.Count - 1) + " 件" : "");
        }

        // ================================================================ 裏でのハッシュ計算（起動前からあったファイル）

        private void MarkSize(long size, bool high)
        {
            if (inDirty.Add(size)) (high ? dirtyHigh : dirtyLow).Enqueue(size);
        }

        private int BacklogLeft()
        {
            return dirtyHigh.Count + dirtyLow.Count + sizeOutstanding.Count + trashTasks.Count;
        }

        private void SeedBacklog()
        {
            // 同じ名前のファイルどうしを先に（同名の一覧が早く固まるように）、残りはそのあと
            if (sameNameWarn)
            {
                foreach (FileEntry head in byName.Values)
                {
                    if (head.NextName == null) continue;
                    bool merged;
                    CollectNameGroups(head, nameMembers, nameBounds, out merged);
                    int start = 0;
                    foreach (int end in nameBounds)
                    {
                        if (end - start >= 2 && (merged || end - start <= maxCopies))
                        {
                            for (int i = start; i < end; i++)
                            {
                                FileEntry a = nameMembers[i];
                                if ((a.Flags & F.Dup) == 0) continue;
                                for (int j = i + 1; j < end; j++)
                                {
                                    if (nameMembers[j].Size == a.Size) { MarkSize(a.Size, true); break; }
                                }
                            }
                        }
                        start = end;
                    }
                }
            }
            foreach (KeyValuePair<long, FileEntry> pair in bySize)
            {
                if (pair.Value.NextSize != null) MarkSize(pair.Key, false);
            }
        }

        private void FeedBacklog()
        {
            if (!initialDone || (dirtyHigh.Count == 0 && dirtyLow.Count == 0)) return;
            Stopwatch timer = Stopwatch.StartNew();
            while (jobCount < 64 && timer.ElapsedMilliseconds < 30)
            {
                long size;
                if (dirtyHigh.Count > 0) size = dirtyHigh.Dequeue();
                else if (dirtyLow.Count > 0) size = dirtyLow.Dequeue();
                else break;
                inDirty.Remove(size);
                if (sizeOutstanding.ContainsKey(size)) continue;   // 計算中。終わったらもう一度見る
                ExamineSize(size);
            }
        }

        // 同じサイズのファイルの組について、まだ足りないハッシュの計算を頼む
        private void ExamineSize(long size)
        {
            FileEntry head;
            if (!bySize.TryGetValue(size, out head) || head.NextSize == null) return;
            work.Clear();
            for (FileEntry e = head; e != null; e = e.NextSize) work.Add(e);

            // 重複の一覧を作らない設定のときは、同じ名前のファイルどうしだけ比べれば足りる
            Dictionary<string, int> nameCount = null;
            List<string> mateKeys = null;
            if (existing == 0)
            {
                if (!sameNameWarn) return;
                nameCount = new Dictionary<string, int>(nameComparer);
                mateKeys = new List<string>(work.Count);
                foreach (FileEntry e in work)
                {
                    string key = (e.Flags & F.Name) == 0 ? null : MateKey(e);
                    mateKeys.Add(key);
                    if (key == null) continue;
                    int n;
                    nameCount.TryGetValue(key, out n);
                    nameCount[key] = n + 1;
                }
            }

            int queued = 0;
            for (int i = 0; i < work.Count; i++)
            {
                FileEntry e = work[i];
                if ((e.Flags & (F.HashFailed | F.JobQueued)) != 0) continue;
                if (e.H != null && e.H.Quick != null) continue;
                if (nameCount != null)
                {
                    int n;
                    if (mateKeys[i] == null || !nameCount.TryGetValue(mateKeys[i], out n) || n < 2) continue;
                }
                EnqueueJob(e, false);
                queued++;
            }
            if (queued > 0 || existing == 0 || !fullVerify) return;

            // 抜き取りまで一致したものは、全体の SHA-256 で確かめる
            work.Sort(delegate(FileEntry a, FileEntry b) { return Util.BytesCompare(a.H == null ? null : a.H.Quick, b.H == null ? null : b.H.Quick); });
            int start = 0;
            while (start < work.Count)
            {
                byte[] quick = work[start].H == null ? null : work[start].H.Quick;
                int end = start + 1;
                while (end < work.Count && quick != null && work[end].H != null && Util.BytesEqual(work[end].H.Quick, quick)) end++;
                if (quick != null && end - start >= 2)
                {
                    for (int i = start; i < end; i++)
                    {
                        FileEntry e = work[i];
                        if (e.H.Full == null && (e.Flags & (F.HashFailed | F.JobQueued)) == 0) EnqueueJob(e, true);
                    }
                }
                start = end;
            }
        }

        private void EnqueueJob(FileEntry entry, bool full)
        {
            var job = new HashJob();
            job.Entry = entry; job.Path = entry.FullPath; job.Size = entry.Size; job.MTime = entry.MTime; job.Full = full;
            entry.Flags |= F.JobQueued;
            int n;
            sizeOutstanding.TryGetValue(entry.Size, out n);
            sizeOutstanding[entry.Size] = n + 1;
            jobCount++;
            jobs.Enqueue(job);
            jobSignal.Set();
        }

        private void HashProc()
        {
            Native.BeginBackgroundMode();
            while (!stop)
            {
                HashJob job;
                if (!jobs.TryDequeue(out job)) { jobSignal.WaitOne(500); continue; }
                HashResult result;
                try { result = Hasher.Compute(job.Path, job.Full ? Hasher.Full : Hasher.Quick, false, cancelCheck); }
                catch (Exception ex) { result = new HashResult(); result.Status = HashResult.Busy; result.Error = ex.Message; }
                Interlocked.Increment(ref hashCount);
                result.Job = job;
                results.Enqueue(result);
                wake.Set();
            }
        }

        private void ApplyHashResults()
        {
            HashResult r;
            int count = 0;
            while (results.TryDequeue(out r))
            {
                HashJob job = r.Job;
                FileEntry e = job.Entry;
                jobCount--;
                e.Flags &= ~F.JobQueued;
                int n;
                if (sizeOutstanding.TryGetValue(job.Size, out n))
                {
                    if (n <= 1) { sizeOutstanding.Remove(job.Size); MarkSize(job.Size, true); }
                    else sizeOutstanding[job.Size] = n - 1;
                }
                if (r.Status == HashResult.Canceled || e.IsDead || e.Size != job.Size || e.MTime != job.MTime) continue;
                if (r.Status == HashResult.Gone)
                {
                    if (RootOnline(job.Path)) RemoveEntry(e);
                    continue;
                }
                if (r.Status != HashResult.Ok)
                {
                    e.Flags |= F.HashFailed;
                    failedEntries.Add(e);
                    if (++hashFailLogged <= 50) Log("内容を確認できません（次の再スキャンでやり直します）: " + job.Path + " : " + r.Error, "WARN");
                    continue;
                }
                if (r.Size != e.Size)
                {
                    QueuePending(job.Path, 0, false, Now(), null);   // 索引と食い違っている → 確認し直す
                    continue;
                }
                if (e.H == null) e.H = new HashData();
                e.H.Volume = r.Volume;
                e.H.FileIndex = r.FileIndex;
                if (r.Quick != null) e.H.Quick = r.Quick;
                if (r.Full != null) { e.H.Full = r.Full; e.H.FreshStamp = 0; }
                Touch(e);
                RequestAnalysis(60);
                if (++count >= 5000) break;
            }
        }

        // ExistingDuplicates = 'Trash' のとき: 起動前からあった重複を、読み直して確かめたうえで 1 件ずつごみ箱へ
        private void ProcessTrashTask()
        {
            if (trashTasks.Count == 0 || !initialDone) return;
            if (pending.Count > 0 && nextPendingDue <= Now()) return;   // 新しく来たファイルの確認を優先
            KeyValuePair<FileEntry, FileEntry> task = trashTasks.Dequeue();
            FileEntry target = task.Key, keep = task.Value;
            target.Flags &= ~F.TrashQueued;
            checkStamp++;
            try
            {
                if (target.IsDead || keep.IsDead || (target.Flags & F.Restored) != 0) return;
                if (!VerifyCand(target) || !VerifyCand(keep)) return;
                if (HasNameConflict(target))
                {
                    Log("起動前からあった重複（同じ名前で内容が違うファイルがあるため移動なし）: " + target.FullPath + "  <=>  " + keep.FullPath);
                    target.Flags |= F.TrashFailed;
                    failedEntries.Add(target);
                    return;
                }
                int a = EnsureFull(target, true), b = a == HashResult.Ok ? EnsureFull(keep, true) : a;
                if (a == HashResult.Canceled || b == HashResult.Canceled) throw new CanceledException();
                if (a != HashResult.Ok || b != HashResult.Ok) throw new BusyException("使用中です");
                if (!Util.BytesEqual(target.H.Full, keep.H.Full) || SameFile(target, keep)) return;
                if (TryRecycle(target, keep, true)) RemoveEntry(target);
                else { target.Flags |= F.TrashFailed; failedEntries.Add(target); }
            }
            catch (CanceledException) { throw; }
            catch (Exception ex)
            {
                target.Flags |= F.TrashFailed;
                failedEntries.Add(target);
                if (!(ex is BusyException)) Log("起動前からあった重複の処理でエラー: " + target.FullPath + " : " + ex.Message, "ERROR");
            }
        }

        // 重複の片付けを止める理由になる「名前がまったく同じで内容が違うファイル」があるか
        // （番号「 (1)」違いの名前は内容が違うのがふつうなので、ここでは数えない）
        private bool HasNameConflict(FileEntry entry)
        {
            if ((entry.Flags & F.Name) == 0) return false;
            FileEntry head;
            if (!byName.TryGetValue(NameKey(entry), out head)) return false;
            int count = 0;
            bool conflict = false;
            for (FileEntry e = head; e != null; e = e.NextName)
            {
                if (!nameComparer.Equals(e.Name, entry.Name)) continue;
                if (++count > maxCopies) return false;
                if (e == entry) continue;
                if (e.Size != entry.Size) conflict = true;
                else if (e.H != null && entry.H != null && e.H.Quick != null && entry.H.Quick != null && !Util.BytesEqual(e.H.Quick, entry.H.Quick)) conflict = true;
            }
            return conflict;
        }

        // ================================================================ 一覧（CSV）の作成と、起動前からあったものの通知

        private void RequestAnalysis(double seconds)
        {
            if (!initialDone) return;
            long due = Now() + (long)(seconds * Second);
            // 作り直しが続かないよう、前回かかった時間に応じて間隔を空ける
            long gap = Math.Max((backlogWasBusy ? 300 : 30) * Second, lastAnalysisTicks * 20);
            if (seconds > 5 && due < lastAnalysisEnd + gap) due = lastAnalysisEnd + gap;
            if (due < analysisDue) analysisDue = due;
        }

        private sealed class DupGroup
        {
            public long Size;
            public bool Verified;
            public List<FileEntry> Members;
        }

        private void RunAnalysis()
        {
            analysisDue = long.MaxValue;
            Stopwatch timer = Stopwatch.StartNew();
            bool first = !firstAnalysisDone;
            firstAnalysisDone = true;

            int nameGroups = 0, nameNew = 0;
            if (sameNameWarn) AnalyzeNames(out nameGroups, out nameNew);
            int dupGroups = 0, dupNew = 0, dupExtra = 0;
            long dupBytes = 0;
            if (existing != 0) AnalyzeDuplicates(out dupGroups, out dupNew, out dupExtra, out dupBytes);
            if (programListDirty) WriteProgramFolders();

            deferredNameGroups += nameNew;
            deferredDupGroups += dupNew;
            bool busy = BacklogLeft() > 0;
            if (first)
            {
                Log(string.Format("同じ名前で内容が違うファイル: {0:N0} 組 / 重複: {1:N0} 組（余分 {2:N0} 個・{3}）{4}",
                    nameGroups, dupGroups, dupExtra, Util.SizeText(dupBytes), busy ? " ※ 内容の確認が進むと増減します" : ""));
            }
            // 内容の確認が続いている間は何度も知らせない（最初の 1 回と、確認が終わったときにまとめて知らせる）
            if (first || !busy) FlushDeferred(nameGroups, dupGroups, dupExtra, dupBytes);

            lastAnalysisTicks = timer.Elapsed.Ticks;
            lastAnalysisEnd = Now();
        }

        private void FlushDeferred(int nameGroups, int dupGroups, int dupExtra, long dupBytes)
        {
            if (deferredNameGroups == 0 && deferredDupGroups == 0) { deferredNameRows.Clear(); deferredDupRows.Clear(); return; }
            string time = DateTime.Now.ToString("HH:mm:ss");
            foreach (Notice row in deferredNameRows) { row.Time = time; Notices.Enqueue(row); }
            foreach (Notice row in deferredDupRows) { row.Time = time; Notices.Enqueue(row); }
            if (deferredNameGroups > MaxSampleRows)
            {
                Enqueue("お知らせ", string.Format("同じ名前で内容が違うファイル: 新たに {0:N0} 組（全部で {1:N0} 組）", deferredNameGroups, nameGroups), "「同名の一覧」ボタンで全件を確認できます", "");
            }
            if (deferredDupGroups > MaxSampleRows || (existing == 2 && deferredDupGroups > 0))
            {
                Enqueue("お知らせ", string.Format("起動前からあった重複: 新たに {0:N0} 組（全部で {1:N0} 組・余分 {2:N0} 個・{3}）", deferredDupGroups, dupGroups, dupExtra, Util.SizeText(dupBytes)),
                    existing == 2 ? "確かめたものから順にごみ箱へ移動します" : "「重複の一覧」ボタンで全件を確認できます", "");
            }
            if (deferredNameGroups > 0) Log(string.Format("同じ名前で内容が違うファイル: 新たに {0:N0} 組（一覧: {1}）", deferredNameGroups, sameNameCsv));
            if (deferredDupGroups > 0) Log(string.Format("起動前からあった重複: 新たに {0:N0} 組（一覧: {1}）", deferredDupGroups, duplicateCsv));
            deferredNameRows.Clear();
            deferredDupRows.Clear();
            deferredNameGroups = deferredDupGroups = 0;
        }

        private static void AddDeferredRow(List<Notice> rows, string kind, FileEntry target, FileEntry other, string note, int groupsSoFar)
        {
            // 少ないうちは 1 件ずつ、多いときは最初の数件だけ見せて残りは件数で知らせる
            if (groupsSoFar > MaxSampleRows) { if (rows.Count > 5) rows.RemoveRange(5, rows.Count - 5); return; }
            rows.Add(PairNotice(kind, target, other, note));
        }

        // 同じ名前のファイルを内容ごとに分ける。確かめられていないものは「違う」と決めつけない。
        // 戻り値: 内容の種類の数。cls[i] = 種類の番号、unsure[i] = 同じ種類の中に未確認のものがある
        private static int Classify(List<FileEntry> m, int[] cls, bool[] unsure)
        {
            int n = m.Count, next = 0;
            for (int i = 0; i < n; i++) { cls[i] = -1; unsure[i] = false; }
            var group = new List<int>();
            var sub = new List<int>();
            for (int i = 0; i < n; i++)
            {
                if (cls[i] >= 0) continue;
                group.Clear();
                bool allQuick = true;
                for (int j = i; j < n; j++)
                {
                    if (cls[j] >= 0 || m[j].Size != m[i].Size) continue;
                    group.Add(j);
                    if (m[j].H == null || m[j].H.Quick == null) allQuick = false;
                }
                if (group.Count == 1) { cls[i] = next++; continue; }
                if (!allQuick)
                {
                    foreach (int j in group) { cls[j] = next; unsure[j] = true; }
                    next++;
                    continue;
                }
                for (int a = 0; a < group.Count; a++)
                {
                    int ja = group[a];
                    if (cls[ja] >= 0) continue;
                    sub.Clear();
                    bool allFull = true;
                    for (int b = a; b < group.Count; b++)
                    {
                        int jb = group[b];
                        if (cls[jb] >= 0 || !Util.BytesEqual(m[jb].H.Quick, m[ja].H.Quick)) continue;
                        sub.Add(jb);
                        if (m[jb].H.Full == null) allFull = false;
                    }
                    if (sub.Count == 1) { cls[ja] = next++; continue; }
                    if (!allFull)
                    {
                        foreach (int j in sub) { cls[j] = next; unsure[j] = true; }
                        next++;
                        continue;
                    }
                    for (int x = 0; x < sub.Count; x++)
                    {
                        int jx = sub[x];
                        if (cls[jx] >= 0) continue;
                        for (int y = x; y < sub.Count; y++)
                        {
                            int jy = sub[y];
                            if (cls[jy] < 0 && Util.BytesEqual(m[jy].H.Full, m[jx].H.Full)) cls[jy] = next;
                        }
                        next++;
                    }
                }
            }
            return next;
        }

        private static string ClassLabel(int index)
        {
            string label = "";
            do { label = (char)('A' + index % 26) + label; index = index / 26 - 1; } while (index >= 0);
            return label;
        }

        private static void Csv(StringBuilder sb, string value, bool last)
        {
            sb.Append('"');
            if (value.Length > 0 && (value[0] == '=' || value[0] == '+' || value[0] == '-' || value[0] == '@')) sb.Append('\'');   // 表計算ソフトに数式と解釈させない
            foreach (char c in value) { if (c == '"') sb.Append("\"\""); else sb.Append(c); }
            sb.Append('"');
            if (last) sb.Append("\r\n"); else sb.Append(',');
        }

        private static string TimeText(long utcTicks)
        {
            try { return new DateTime(utcTicks, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"); } catch { return ""; }
        }

        private void WriteReport(string file, Action<StreamWriter> write)
        {
            string temp = file + ".tmp";
            try
            {
                using (var writer = new StreamWriter(temp, false, new UTF8Encoding(true))) write(writer);
                if (File.Exists(file)) File.Replace(temp, file, null); else File.Move(temp, file);
                reportErrorLogged.Remove(file);
            }
            catch (Exception ex)
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
                if (reportErrorLogged.Add(file)) Log("一覧を更新できません（Excel などで開いている間は更新されません）: " + file + " : " + ex.Message, "WARN");
            }
        }

        private void AnalyzeNames(out int groupCount, out int newCount)
        {
            groupCount = 0; newCount = 0;
            var heads = new List<KeyValuePair<string, FileEntry>>();
            foreach (KeyValuePair<string, FileEntry> pair in byName) if (pair.Value.NextName != null) heads.Add(pair);
            heads.Sort(delegate(KeyValuePair<string, FileEntry> a, KeyValuePair<string, FileEntry> b)
            {
                int c = string.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase);
                return c != 0 ? c : string.CompareOrdinal(a.Key, b.Key);
            });

            var sb = new StringBuilder();
            sb.Append("\"グループ\",\"ファイル名\",\"内容\",\"確認\",\"サイズ\",\"更新日時\",\"フォルダ\",\"パス\"\r\n");
            var generic = new List<Tuple<string, int, bool>>();   // 名前, 個数, 番号違いを含めた数か
            var members = new List<FileEntry>();
            int[] cls = new int[16];
            bool[] unsure = new bool[16];
            int[] order = new int[16];

            foreach (KeyValuePair<string, FileEntry> headPair in heads)
            {
                // 1 本の列は、番号「 (1)」の扱いによって複数の組に分かれることがある（「同じ名前」の決め方を参照）
                bool merged;
                string plainName = CollectNameGroups(headPair.Value, nameMembers, nameBounds, out merged);
                // 番号違いを含めると多すぎてまとめなかった名前は、その数を「ありふれた名前」の一覧に載せておく
                if (plainName != null && !merged && nameBounds.Count > 1) generic.Add(Tuple.Create(plainName, nameMembers.Count, true));
                int groupStart = 0;
                foreach (int groupEnd in nameBounds)
                {
                    members.Clear();
                    for (int i = groupStart; i < groupEnd; i++) members.Add(nameMembers[i]);
                    groupStart = groupEnd;
                    if (members.Count < 2) continue;
                    if (!merged && members.Count > maxCopies) { generic.Add(Tuple.Create(members[0].Name, members.Count, false)); continue; }
                    if (members.Count > cls.Length) { cls = new int[members.Count]; unsure = new bool[members.Count]; order = new int[members.Count]; }
                    int kinds = Classify(members, cls, unsure);
                    if (kinds < 2) continue;
                    groupCount++;

                    for (int i = 0; i < members.Count; i++) order[i] = i;
                    int[] clsRef = cls;
                    List<FileEntry> memberRef = members;
                    Array.Sort(order, 0, members.Count, Comparer<int>.Create(delegate(int x, int y)
                    {
                        int c = clsRef[x].CompareTo(clsRef[y]);
                        return c != 0 ? c : string.Compare(memberRef[x].Dir.Path, memberRef[y].Dir.Path, StringComparison.OrdinalIgnoreCase);
                    }));
                    for (int k = 0; k < members.Count; k++)
                    {
                        int i = order[k];
                        FileEntry e = members[i];
                        int same = 0;
                        for (int j = 0; j < members.Count; j++) if (cls[j] == cls[i]) same++;
                        Csv(sb, groupCount.ToString(), false);
                        Csv(sb, e.Name, false);
                        Csv(sb, ClassLabel(cls[i]), false);
                        Csv(sb, same < 2 ? "" : unsure[i] ? "同じ内容かどうか未確認" : "同じ内容", false);
                        Csv(sb, e.Size.ToString(), false);
                        Csv(sb, TimeText(e.MTime), false);
                        Csv(sb, e.Dir.Path, false);
                        Csv(sb, e.FullPath, true);
                    }

                    // まだ知らせていないファイルを含む組だけを「新しい組」として数える
                    FileEntry target = null;
                    for (int i = 0; i < members.Count; i++)
                    {
                        FileEntry e = members[i];
                        if ((e.Flags & F.NameNotified) == 0 && (target == null || e.MTime > target.MTime)) target = e;
                    }
                    if (target == null) continue;
                    newCount++;
                    int targetClass = cls[members.IndexOf(target)];
                    FileEntry other = null;
                    int differ = 0;
                    for (int i = 0; i < members.Count; i++)
                    {
                        if (cls[i] == targetClass) continue;
                        differ++;
                        if (other == null || members[i].MTime > other.MTime) other = members[i];
                    }
                    foreach (FileEntry e in members)
                    {
                        if ((e.Flags & F.NameNotified) == 0) { e.Flags |= F.NameNotified; Touch(e); }
                    }
                    AddDeferredRow(deferredNameRows, "同名・内容違い", target, other, differ > 1 ? "ほか " + (differ - 1) + " 件" : "", deferredNameGroups + newCount);
                }
            }

            string text = sb.ToString();
            WriteReport(sameNameCsv, delegate(StreamWriter writer) { writer.Write(text); });

            generic.Sort(delegate(Tuple<string, int, bool> a, Tuple<string, int, bool> b)
            {
                int c = b.Item2.CompareTo(a.Item2);
                return c != 0 ? c : string.CompareOrdinal(a.Item1, b.Item1);
            });
            var gb = new StringBuilder();
            gb.Append("\"ファイル名\",\"個数\",\"備考\"\r\n");
            foreach (Tuple<string, int, bool> row in generic)
            {
                Csv(gb, row.Item1, false);
                Csv(gb, row.Item2.ToString(), false);
                Csv(gb, row.Item3 ? "「 (1)」などの番号違いを含めた数。多いので番号違いはまとめず、名前が完全に同じものどうしだけ比べています（まとめるには SameNameMaxNumbered を増やす）" : "", true);
            }
            string genericText = gb.ToString();
            WriteReport(genericCsv, delegate(StreamWriter writer) { writer.Write(genericText); });
        }

        private void AnalyzeDuplicates(out int groupCount, out int newCount, out int extraFiles, out long extraBytes)
        {
            groupCount = 0; newCount = 0; extraFiles = 0; extraBytes = 0;
            var groups = new List<DupGroup>();
            var list = new List<FileEntry>();
            Comparison<FileEntry> byHash = delegate(FileEntry a, FileEntry b)
            {
                int c = Util.BytesCompare(a.H.Quick, b.H.Quick);
                return c != 0 ? c : Util.BytesCompare(a.H.Full, b.H.Full);
            };

            foreach (KeyValuePair<long, FileEntry> pair in bySize)
            {
                if (pair.Value.NextSize == null) continue;
                list.Clear();
                for (FileEntry e = pair.Value; e != null; e = e.NextSize) if (e.H != null && e.H.Quick != null) list.Add(e);
                if (list.Count < 2) continue;
                list.Sort(byHash);
                int start = 0;
                while (start < list.Count)
                {
                    int end = start + 1;
                    bool allFull = list[start].H.Full != null;
                    while (end < list.Count && Util.BytesEqual(list[end].H.Quick, list[start].H.Quick))
                    {
                        if (list[end].H.Full == null) allFull = false;
                        end++;
                    }
                    if (end - start >= 2)
                    {
                        if (!allFull) AddMixedGroup(groups, list, start, end, pair.Key);
                        else
                        {
                            int s = start;
                            while (s < end)
                            {
                                int t = s + 1;
                                while (t < end && Util.BytesEqual(list[t].H.Full, list[s].H.Full)) t++;
                                if (t - s >= 2) AddDupGroup(groups, list, s, t, pair.Key, true);
                                s = t;
                            }
                        }
                    }
                    start = end;
                }
            }

            // 無駄になっている容量の大きい順
            groups.Sort(delegate(DupGroup a, DupGroup b) { return (b.Size * (b.Members.Count - 1)).CompareTo(a.Size * (a.Members.Count - 1)); });
            var sb = new StringBuilder();
            sb.Append("\"グループ\",\"確認\",\"サイズ\",\"ファイル名\",\"作成日時\",\"更新日時\",\"フォルダ\",\"パス\",\"SHA-256\"\r\n");
            int number = 0;
            foreach (DupGroup g in groups)
            {
                number++;
                groupCount++;
                extraFiles += g.Members.Count - 1;
                extraBytes += g.Size * (g.Members.Count - 1);
                // 作成日時がいちばん古いものを先頭（＝残す候補）にする
                g.Members.Sort(delegate(FileEntry a, FileEntry b)
                {
                    int c = a.CTime.CompareTo(b.CTime);
                    if (c != 0) return c;
                    string pa = a.FullPath, pb = b.FullPath;
                    c = pa.Length.CompareTo(pb.Length);
                    return c != 0 ? c : string.CompareOrdinal(pa, pb);
                });
                bool isNew = false;
                int whole = 0;   // 全体を読んだ個数（同じ組の中では、読んだものどうしは必ず一致している）
                foreach (FileEntry e in g.Members) if (e.H.Full != null) whole++;
                foreach (FileEntry e in g.Members)
                {
                    if ((e.Flags & F.DupNotified) == 0) isNew = true;
                    Csv(sb, number.ToString(), false);
                    Csv(sb, e.H.Full != null && whole >= 2 ? "全体を確認済み（SHA-256 一致）" : "未確認（サイズと抜き取りが一致）", false);
                    Csv(sb, g.Size.ToString(), false);
                    Csv(sb, e.Name, false);
                    Csv(sb, TimeText(e.CTime), false);
                    Csv(sb, TimeText(e.MTime), false);
                    Csv(sb, e.Dir.Path, false);
                    Csv(sb, e.FullPath, false);
                    Csv(sb, HexText(e.H.Full), true);
                }
                FileEntry keep = g.Members[0];
                if (isNew)
                {
                    newCount++;
                    foreach (FileEntry e in g.Members)
                    {
                        if ((e.Flags & F.DupNotified) == 0) { e.Flags |= F.DupNotified; Touch(e); }
                    }
                    if (existing == 1)
                    {
                        // 警告画面から削除できるので、全体を読み比べていない組にはそのことを書いておく
                        AddDeferredRow(deferredDupRows, "既存の重複", g.Members[g.Members.Count - 1], keep,
                            g.Members.Count > 2 ? "全部で " + g.Members.Count + " 個" : "", deferredDupGroups + newCount);
                    }
                }
                if (existing == 2 && g.Verified)
                {
                    for (int i = 1; i < g.Members.Count; i++)
                    {
                        FileEntry e = g.Members[i];
                        if ((e.Flags & (F.Restored | F.TrashFailed | F.TrashQueued)) != 0) continue;
                        e.Flags |= F.TrashQueued;
                        trashTasks.Enqueue(new KeyValuePair<FileEntry, FileEntry>(e, keep));
                    }
                }
            }
            string text = sb.ToString();
            WriteReport(duplicateCsv, delegate(StreamWriter writer) { writer.Write(text); });
        }

        // 全体を読んだファイルと、まだ読んでいないファイルが混ざっている場合。
        // 全体を読んで違うと分かっているものどうしは、同じ組にしない
        private static void AddMixedGroup(List<DupGroup> groups, List<FileEntry> list, int start, int end, long size)
        {
            int known = start;   // 並べ替えで、全体を読んだものが前、まだのものが後ろに来ている
            while (known < end && list[known].H.Full != null) known++;
            int bestStart = start, bestEnd = start;
            for (int s = start; s < known; )
            {
                int t = s + 1;
                while (t < known && Util.BytesEqual(list[t].H.Full, list[s].H.Full)) t++;
                if (t - s > bestEnd - bestStart) { bestStart = s; bestEnd = t; }
                s = t;
            }
            for (int s = start; s < known; )
            {
                int t = s + 1;
                while (t < known && Util.BytesEqual(list[t].H.Full, list[s].H.Full)) t++;
                if (s != bestStart && t - s >= 2) AddDupGroup(groups, list, s, t, size, true);
                s = t;
            }
            var mixed = list.GetRange(bestStart, bestEnd - bestStart);
            mixed.AddRange(list.GetRange(known, end - known));
            AddDupGroup(groups, mixed, 0, mixed.Count, size, false);
        }

        private static void AddDupGroup(List<DupGroup> groups, List<FileEntry> list, int start, int end, long size, bool verified)
        {
            // ハードリンクなど、同じ実体を指しているものは 1 つに数える
            var members = new List<FileEntry>(end - start);
            Dictionary<ulong, uint> seen = null;
            for (int i = start; i < end; i++)
            {
                FileEntry e = list[i];
                if (e.H.FileIndex != 0)
                {
                    if (seen == null) seen = new Dictionary<ulong, uint>();
                    uint volume;
                    if (seen.TryGetValue(e.H.FileIndex, out volume)) { if (volume == e.H.Volume) continue; }
                    else seen[e.H.FileIndex] = e.H.Volume;
                }
                members.Add(e);
            }
            if (members.Count < 2) return;   // 1 個しか残らなければ重複ではない
            var g = new DupGroup();
            g.Size = size; g.Verified = verified; g.Members = members;
            groups.Add(g);
        }

        // ================================================================ 状態の保存（計算済みのハッシュと「知らせ済み」の印）

        private static void WriteText(BinaryWriter writer, string text)
        {
            // ファイル名には不正な文字の並びが含まれることがあるため、UTF-16 のまま書く
            writer.Write(text.Length);
            for (int i = 0; i < text.Length; i++) writer.Write((ushort)text[i]);
        }

        private static string ReadText(BinaryReader reader)
        {
            int length = reader.ReadInt32();
            if (length < 0 || length > 40000) throw new InvalidDataException();
            var chars = new char[length];
            for (int i = 0; i < length; i++) chars[i] = (char)reader.ReadUInt16();
            return new string(chars);
        }

        private static void WriteRecord(BinaryWriter writer, string name, long size, long mtime, long ctime, int flags, HashData h)
        {
            WriteText(writer, name);
            writer.Write(size); writer.Write(mtime); writer.Write(ctime);
            int bits = flags & F.Persist;
            if (h != null && h.Quick != null) bits |= 0x40;
            if (h != null && h.Full != null) bits |= 0x80;
            writer.Write((byte)bits);
            if ((bits & 0x40) != 0) writer.Write(h.Quick);
            if ((bits & 0x80) != 0) writer.Write(h.Full);
            if ((bits & 0xC0) != 0) { writer.Write(h.Volume); writer.Write(h.FileIndex); }
        }

        private static CacheRec ReadRecord(BinaryReader reader, out string name)
        {
            name = ReadText(reader);
            var rec = new CacheRec();
            rec.Size = reader.ReadInt64(); rec.MTime = reader.ReadInt64(); rec.CTime = reader.ReadInt64();
            int bits = reader.ReadByte();
            rec.Flags = bits & F.Persist;
            if ((bits & 0xC0) != 0)
            {
                rec.H = new HashData();
                if ((bits & 0x40) != 0) { rec.H.Quick = reader.ReadBytes(16); if (rec.H.Quick.Length != 16) throw new EndOfStreamException(); }
                if ((bits & 0x80) != 0) { rec.H.Full = reader.ReadBytes(32); if (rec.H.Full.Length != 32) throw new EndOfStreamException(); }
                rec.H.Volume = reader.ReadUInt32();
                rec.H.FileIndex = reader.ReadUInt64();
            }
            return rec;
        }

        private static List<string> ReadTextList(BinaryReader reader)
        {
            int n = reader.ReadInt32();
            if (n < 0 || n > 10000000) throw new InvalidDataException();
            var list = new List<string>(Math.Min(n, 100000));
            for (int i = 0; i < n; i++) list.Add(ReadText(reader));
            return list;
        }

        private static void WriteTextList(BinaryWriter writer, ICollection<string> items)
        {
            writer.Write(items.Count);
            foreach (string item in items) WriteText(writer, item);
        }

        // cache.bin の並び:
        //   目印・版・抜き取りの大きさ / 通し番号 / 一覧全体を含むか / 設定の要約 / 読み終えた監視フォルダ / アプリのフォルダ /
        //   確認待ちだったファイル / 調べる前だった新しいフォルダ / フォルダごとのファイルの記録 / ごみ箱へ移動した記録
        private void LoadCache()
        {
            if (!File.Exists(cacheFile)) { DropJournal(); return; }
            try
            {
                int count = 0;
                bool full;
                string key;
                using (var reader = new BinaryReader(new FileStream(cacheFile, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16)))
                {
                    if (reader.ReadInt32() != CacheMagic || reader.ReadInt32() != CacheVersion || reader.ReadInt32() != Hasher.Block)
                    {
                        Log("保存されている確認結果は形式が古いため使いません（最初から確認し直します）", "WARN");
                        DropJournal();
                        return;
                    }
                    snapshotId = reader.ReadInt64();
                    full = reader.ReadByte() == 1;
                    key = ReadText(reader);
                    foreach (string root in ReadTextList(reader)) savedRoots.Add(root);
                    savedPrograms.AddRange(ReadTextList(reader));
                    int waiting = reader.ReadInt32();
                    for (int i = 0; i < waiting; i++) { string path = ReadText(reader); savedPending[path] = reader.ReadByte(); }
                    savedTrees.AddRange(ReadTextList(reader));
                    while (reader.ReadByte() == 1)
                    {
                        string dir = ReadText(reader);
                        int n = reader.ReadInt32();
                        if (n < 0) throw new InvalidDataException();
                        var map = new Dictionary<string, CacheRec>(n, Util.IC);
                        for (int i = 0; i < n; i++)
                        {
                            string name;
                            CacheRec rec = ReadRecord(reader, out name);
                            map[name] = rec;
                            count++;
                        }
                        cacheLookup[dir] = map;
                    }
                    int t = reader.ReadInt32();
                    for (int i = 0; i < t; i++)
                    {
                        string path = ReadText(reader);
                        long ctime = reader.ReadInt64(), when = reader.ReadInt64();
                        trashed[path] = new long[] { ctime, when };
                    }
                }

                savedUsable = scanOnce && full && key == settingsKey;
                if (savedUsable) ReplayJournal();
                else
                {
                    // 一覧としては使わない（ハッシュと「知らせ済み」の印だけ、スキャンで見つけたファイルに引き継ぐ）
                    if (scanOnce && full) Log("対象の範囲に関わる設定が変わったため、フォルダを読み直します。");
                    savedRoots.Clear();
                    savedPrograms.Clear();
                    savedPending.Clear();
                    savedTrees.Clear();
                    DropJournal();
                }
                Log(string.Format("前回までの確認結果を読み込みました（{0:N0} ファイル分）", count));
            }
            catch (Exception ex)
            {
                cacheLookup.Clear();
                trashed.Clear();
                savedRoots.Clear();
                savedPrograms.Clear();
                savedPending.Clear();
                savedTrees.Clear();
                savedUsable = false;
                DropJournal();
                Log("前回までの確認結果を読み込めませんでした（最初から確認し直します）: " + ex.Message, "WARN");
            }
        }

        // ================================================================ 変更の追記（Scan = 'Once'）
        //
        // 一覧全体（cache.bin、数十 MB になる）を変更のたびに書き直すのは無駄が大きいので、ふだんは変わった分だけを
        // changes.bin の末尾に追記する。次の起動では cache.bin を読んだあと changes.bin を順に当てはめれば、終了直前の状態に戻る。
        // サインアウトや強制終了で突然止められても、失うのは最後の数秒分だけで済む。
        //
        // 記録の種類: 1 ファイルの登録・更新 / 2 ファイルの削除 / 3 フォルダの削除 / 4 フォルダの移動 / 5 フォルダの登録 /
        //             6 アプリのフォルダの一覧 / 7 ごみ箱へ移動した記録 / 8 確認待ちに入った / 9 調べる前の新しいフォルダの一覧 / 10 確認が済んだ

        private BinaryWriter J(byte type)
        {
            if (journalBuffer == null) { journalBuffer = new MemoryStream(); journalWriter = new BinaryWriter(journalBuffer); }
            journalWriter.Write(type);
            return journalWriter;
        }

        private static bool IsAttached(FileEntry e)
        {
            FileEntry found;
            return !e.IsDead && e.Dir != null && e.Dir.Files.TryGetValue(e.Name, out found) && found == e;
        }

        // ハッシュや「知らせ済み」の印が変わった
        private void Touch(FileEntry e)
        {
            cacheDirty = true;
            if (journalOn && IsAttached(e)) JournalUpsert(e);
        }

        private void JournalUpsert(FileEntry e)
        {
            BinaryWriter w = J(1);
            WriteText(w, e.Dir.Path);
            WriteRecord(w, e.Name, e.Size, e.MTime, e.CTime, e.Flags, e.H);
        }

        private static int PendingBits(PendingItem item)
        {
            return (item.Created ? 1 : 0) | (item.Carry != null ? 2 : 0);
        }

        private void JournalPending(string path, PendingItem item)
        {
            if (!journalOn) return;
            BinaryWriter w = J(8);
            WriteText(w, path);
            w.Write((byte)PendingBits(item));
        }

        private void JournalPendingDone(string path)
        {
            if (journalOn) WriteText(J(10), path);
        }

        private void FlushJournal()
        {
            lastJournalFlush = Now();
            if (!journalOn) return;
            if (journalPrograms) { journalPrograms = false; WriteTextList(J(6), programRoots); }
            if (journalTrees) { journalTrees = false; WriteTextList(J(9), newTrees.Keys); }
            if (journalBuffer == null || journalBuffer.Length == 0) return;
            try
            {
                if (journalStream == null)
                {
                    journalStream = new FileStream(journalFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read, 1 << 16);
                    if (journalStream.Length < 12)
                    {
                        journalStream.SetLength(0);
                        var header = new BinaryWriter(journalStream);
                        header.Write(JournalMagic);
                        header.Write(snapshotId);
                        header.Flush();
                    }
                    journalStream.Seek(0, SeekOrigin.End);
                }
                journalBuffer.WriteTo(journalStream);
                journalStream.Flush();
                journalBytes = journalStream.Length;
                journalBuffer.SetLength(0);
            }
            catch (Exception ex)
            {
                // 追記できないときは、一覧全体の書き直しに切り替える
                Log("変更を保存できませんでした（一覧全体を保存し直します）: " + ex.Message, "WARN");
                DropJournal();
                journalOn = false;
                snapshotDue = true;
                cacheDirty = true;
            }
        }

        private void DropJournal()
        {
            try { if (journalStream != null) journalStream.Dispose(); } catch { }
            journalStream = null;
            journalBytes = 0;
            if (journalBuffer != null) journalBuffer.SetLength(0);
            try { if (File.Exists(journalFile)) File.Delete(journalFile); } catch { }
        }

        private Dictionary<string, CacheRec> SavedDir(string dir)
        {
            Dictionary<string, CacheRec> map;
            if (!cacheLookup.TryGetValue(dir, out map)) { map = new Dictionary<string, CacheRec>(Util.IC); cacheLookup[dir] = map; }
            return map;
        }

        // cache.bin を読んだ直後に、追記されていた変更を順に当てはめる
        private void ReplayJournal()
        {
            if (!File.Exists(journalFile)) return;
            int applied = 0;
            bool torn = false;
            try
            {
                using (var reader = new BinaryReader(new FileStream(journalFile, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16)))
                {
                    long length = reader.BaseStream.Length;
                    if (length < 12 || reader.ReadInt32() != JournalMagic || reader.ReadInt64() != snapshotId)
                    {
                        // 別の cache.bin に対する追記（cache.bin を書き直した直後に止められた場合など）。中身は cache.bin に入っている
                        reader.Dispose();
                        DropJournal();
                        return;
                    }
                    journalBytes = length;
                    while (reader.BaseStream.Position < length)
                    {
                        try
                        {
                            int type = reader.ReadByte();
                            if (type == 1)
                            {
                                string dir = ReadText(reader), name;
                                CacheRec rec = ReadRecord(reader, out name);
                                SavedDir(dir)[name] = rec;
                            }
                            else if (type == 2)
                            {
                                string dir = ReadText(reader), name = ReadText(reader);
                                Dictionary<string, CacheRec> map;
                                if (cacheLookup.TryGetValue(dir, out map)) map.Remove(name);
                            }
                            else if (type == 3) cacheLookup.Remove(ReadText(reader));
                            else if (type == 4)
                            {
                                string oldPath = ReadText(reader), newPath = ReadText(reader);
                                var moved = new List<KeyValuePair<string, Dictionary<string, CacheRec>>>();
                                foreach (KeyValuePair<string, Dictionary<string, CacheRec>> pair in cacheLookup)
                                {
                                    if (Util.IsSameOrUnder(pair.Key, oldPath)) moved.Add(pair);
                                }
                                foreach (KeyValuePair<string, Dictionary<string, CacheRec>> pair in moved) cacheLookup.Remove(pair.Key);
                                foreach (KeyValuePair<string, Dictionary<string, CacheRec>> pair in moved) cacheLookup[newPath + pair.Key.Substring(oldPath.Length)] = pair.Value;
                            }
                            else if (type == 5) SavedDir(ReadText(reader));
                            else if (type == 6) { List<string> list = ReadTextList(reader); savedPrograms.Clear(); savedPrograms.AddRange(list); }
                            else if (type == 7)
                            {
                                string path = ReadText(reader);
                                long ctime = reader.ReadInt64(), when = reader.ReadInt64();
                                trashed[path] = new long[] { ctime, when };
                            }
                            else if (type == 8) { string path = ReadText(reader); savedPending[path] = reader.ReadByte(); }
                            else if (type == 9) { List<string> list = ReadTextList(reader); savedTrees.Clear(); savedTrees.AddRange(list); }
                            else if (type == 10) savedPending.Remove(ReadText(reader));
                            else throw new InvalidDataException();
                            applied++;
                        }
                        catch (Exception ex)
                        {
                            if (!(ex is EndOfStreamException || ex is InvalidDataException)) throw;
                            torn = true;   // 書いている途中で止められた。ここまでの分を使う
                            break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log("追記されていた変更を読み込めませんでした: " + ex.Message, "WARN");
                torn = true;
            }
            if (torn)
            {
                // 途中で切れた追記の後ろには書き足せないので、一覧全体を書き直して追記を空にする
                snapshotDue = true;
                cacheDirty = true;
            }
            if (applied > 0) Log(string.Format("前回の終了までに追記されていた変更を反映しました（{0:N0} 件）", applied));
        }

        // 保存した一覧から、フォルダを読まずに索引を作る
        private void RestoreSaved()
        {
            foreach (string root in roots) if (savedRoots.Contains(root)) restoredRoots.Add(root);
            if (restoredRoots.Count == 0) return;
            foreach (string dir in savedPrograms)
            {
                string root = RootOf(dir);
                if (root != null && restoredRoots.Contains(root)) programRoots.Add(dir);
            }
            var keys = new List<string>();
            foreach (string key in cacheLookup.Keys)
            {
                string root = RootOf(key);
                if (root != null && restoredRoots.Contains(root)) keys.Add(key);
            }
            foreach (string dir in keys)
            {
                Dictionary<string, CacheRec> map = cacheLookup[dir];
                cacheLookup.Remove(dir);
                if (UnderProgramRoot(dir)) continue;
                DirNode node = GetOrCreateDir(dir);
                foreach (KeyValuePair<string, CacheRec> pair in map)
                {
                    CacheRec rec = pair.Value;
                    string path = Util.Combine(dir, pair.Key);
                    bool nameTracked = NameEligible(pair.Key, path);
                    bool dupTracked = rec.Size >= cfg.MinSizeBytes;
                    if (!nameTracked && !dupTracked) continue;
                    var entry = new FileEntry();
                    entry.Dir = node; entry.Name = pair.Key; entry.Size = rec.Size; entry.MTime = rec.MTime; entry.CTime = rec.CTime;
                    entry.Flags = rec.Flags & F.Persist;
                    entry.H = rec.H;
                    Attach(entry, nameTracked, dupTracked);
                }
            }
            foreach (string root in restoredRoots) rootScanned[root] = true;
            cacheDirty = snapshotDue;
        }

        // cache.bin を書き直す。Scan = 'Once' のときは一覧全体を、そうでなければハッシュか「知らせ済み」の印があるファイルだけを書く
        private void SaveCache()
        {
            lastCacheSave = Now();
            string temp = cacheFile + ".tmp";
            long id = Now();
            try
            {
                using (var writer = new BinaryWriter(new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16)))
                {
                    writer.Write(CacheMagic); writer.Write(CacheVersion); writer.Write(Hasher.Block);
                    writer.Write(id);
                    writer.Write((byte)(scanOnce ? 1 : 0));
                    WriteText(writer, settingsKey);
                    var done = new List<string>();
                    foreach (string root in roots) if (rootScanned[root]) done.Add(root);
                    WriteTextList(writer, done);
                    WriteTextList(writer, programRoots);
                    writer.Write(pending.Count);
                    foreach (KeyValuePair<string, PendingItem> pair in pending) { WriteText(writer, pair.Key); writer.Write((byte)PendingBits(pair.Value)); }
                    WriteTextList(writer, newTrees.Keys);

                    var list = new List<FileEntry>();
                    foreach (DirNode node in dirs.Values)
                    {
                        list.Clear();
                        foreach (FileEntry e in node.Files.Values) if (scanOnce || e.H != null || (e.Flags & F.Persist) != 0) list.Add(e);
                        if (list.Count == 0 && !scanOnce) continue;
                        writer.Write((byte)1);
                        WriteText(writer, node.Path);
                        writer.Write(list.Count);
                        foreach (FileEntry e in list) WriteRecord(writer, e.Name, e.Size, e.MTime, e.CTime, e.Flags, e.H);
                    }
                    // まだ読めていない場所（つながっていないドライブなど）の分は、前回の内容をそのまま持ち越す
                    foreach (KeyValuePair<string, Dictionary<string, CacheRec>> pair in cacheLookup)
                    {
                        if (RootOf(pair.Key) == null || dirs.ContainsKey(pair.Key) || pair.Value.Count == 0) continue;
                        writer.Write((byte)1);
                        WriteText(writer, pair.Key);
                        writer.Write(pair.Value.Count);
                        foreach (KeyValuePair<string, CacheRec> rec in pair.Value) WriteRecord(writer, rec.Key, rec.Value.Size, rec.Value.MTime, rec.Value.CTime, rec.Value.Flags, rec.Value.H);
                    }
                    writer.Write((byte)0);

                    long limit = Now() - 90L * 24 * 3600 * Second;
                    var keep = new List<KeyValuePair<string, long[]>>();
                    foreach (KeyValuePair<string, long[]> pair in trashed) if (pair.Value[1] >= limit) keep.Add(pair);
                    writer.Write(keep.Count);
                    foreach (KeyValuePair<string, long[]> pair in keep) { WriteText(writer, pair.Key); writer.Write(pair.Value[0]); writer.Write(pair.Value[1]); }
                }
                if (File.Exists(cacheFile)) File.Replace(temp, cacheFile, null); else File.Move(temp, cacheFile);
                cacheDirty = false;

                // ここまでの変更はすべて cache.bin に入った。追記は空にして、新しい通し番号で始め直す
                // （古い追記が残っていても、通し番号が違うので次の起動では使われない）
                snapshotId = id;
                snapshotDue = false;
                journalPrograms = journalTrees = false;
                DropJournal();
                journalOn = scanOnce && initialDone && !scanActive && !stop;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
                Log("状態を保存できませんでした: " + ex.Message, "WARN");
            }
        }
    }
}
