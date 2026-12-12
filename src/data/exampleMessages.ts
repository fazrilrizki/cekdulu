export interface ExampleMessage {
  id: string;
  label: string;
  text: string;
}

export const EXAMPLE_MESSAGES: ExampleMessage[] = [
  {
    id: 'apk',
    label: 'Undangan APK',
    text: 'Selamat pagi Bapak/Ibu, kami mengundang kehadiran Bapak/Ibu di acara pernikahan kami. Silakan buka surat undangan digital di sini: https://undangan-nikah-resmi.my.id/Undangan_Pernikahan.apk Info hubungi 081234567890.',
  },
  {
    id: 'paket',
    label: 'Paket Tertahan',
    text: 'JNE Express: Paket Anda dengan resi JNE99812 tertahan di Bea Cukai karena alamat tidak lengkap. Segera verifikasi ulang dalam 2 jam atau paket dikembalikan: https://bit.ly/cek-paket-jne-resmi',
  },
  {
    id: 'hadiah',
    label: 'Hadiah & Rekening',
    text: 'SELAMAT! Nomor Anda terpilih memenangkan hadiah tunai Rp25.000.000 dari undian BRI Poin. Untuk pencairan segera transfer biaya administrasi Rp150.000 ke rekening 123456789012345 atau konfirmasi via http://bri-poin-resmi.xyz',
  },
  {
    id: 'biasa',
    label: 'Pesan Biasa',
    text: 'Halo Pak, nanti sore jadi rapat RT jam 16.00 di balai warga ya. Jangan lupa bawa catatan iuran bulanan. Terima kasih.',
  },
];
