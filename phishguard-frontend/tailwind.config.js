/** @type {import('tailwindcss').Config} */
export default {
    content: [
        "./index.html",
        "./src/**/*.{js,ts,jsx,tsx}",
    ],
    darkMode: 'class',
    theme: {
        extend: {
            colors: {
                navy: {
                    900: '#0a0e1a',
                    800: '#0d1224',
                    700: '#111827',
                    600: '#1a2035',
                },
                cyan: {
                    glow: '#00d4ff',
                },
                danger: '#ff2d55',
                warning: '#ffb800',
                safe: '#00ff88',
            },
            fontFamily: {
                orbitron: ['Orbitron', 'monospace'],
                mono: ['IBM Plex Mono', 'Fira Code', 'monospace'],
            },
            animation: {
                'pulse-glow': 'pulse-glow 2s ease-in-out infinite',
                'scan': 'scan 1.5s ease-in-out infinite',
                'fade-in': 'fade-in 0.5s ease-out',
                'count-up': 'count-up 1s ease-out',
                'blink': 'blink 1s step-end infinite',
            },
            keyframes: {
                'pulse-glow': {
                    '0%, 100%': { boxShadow: '0 0 20px #00d4ff33' },
                    '50%': { boxShadow: '0 0 40px #00d4ff88' },
                },
                'scan': {
                    '0%': { transform: 'translateY(-100%)' },
                    '100%': { transform: 'translateY(100%)' },
                },
                'fade-in': {
                    '0%': { opacity: '0', transform: 'translateY(10px)' },
                    '100%': { opacity: '1', transform: 'translateY(0)' },
                },
                'blink': {
                    '0%, 100%': { opacity: '1' },
                    '50%': { opacity: '0' },
                },
            },
        },
    },
    plugins: [],
}
