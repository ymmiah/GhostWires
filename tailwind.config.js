/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './App.tsx', './index.tsx', './components/**/*.tsx'],
  theme: {
          extend: {
            colors: {
              'hacker-green': '#00ff41',
              'hacker-green-dark': '#277c6b',
              'cyber-blue': '#00bfff',
              'hacker-dark': '#080f13',
              'hacker-dark-2': '#101e23',
              'hacker-red': '#ff8585',
              'text-primary': '#e5e7eb',
              'text-secondary': '#a8b8ca',
            },
            fontFamily: {
              mono: ['ui-monospace', 'Menlo', 'Monaco', 'Cascadia Mono', 'Segoe UI Mono', 'Roboto Mono', 'Oxygen Mono', 'Ubuntu Monospace', 'Source Code Pro', 'Fira Mono', 'Droid Sans Mono', 'Courier New', 'monospace'],
            },
            boxShadow: {
              'glow-green': '0 0 12px rgba(57,245,139,.35)',
              'glow-blue': '0 0 12px rgba(67,214,255,.35)',
              'glow-red': '0 0 5px #ff8585, 0 0 10px #ff8585',
            },
            keyframes: {
              blink: {
                '0%, 100%': { opacity: 1 },
                '50%': { opacity: 0 },
              },
              fadeIn: {
                'from': { opacity: 0, transform: 'translateY(10px)' },
                'to': { opacity: 1, transform: 'translateY(0)' },
              },
              bounce: {
                '0%, 100%': { transform: 'translateY(-25%)', animationTimingFunction: 'cubic-bezier(0.8, 0, 1, 1)' },
                '50%': { transform: 'translateY(0)', animationTimingFunction: 'cubic-bezier(0, 0, 0.2, 1)' }
              }
            },
            animation: {
              blink: 'blink 1s step-end infinite',
              'fade-in': 'fadeIn 0.5s ease-out forwards',
              'bounce': 'bounce 1s infinite',
            }
          },
        },
  plugins: [],
};
