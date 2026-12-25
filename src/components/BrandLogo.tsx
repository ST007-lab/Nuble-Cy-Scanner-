interface BrandLogoProps {
  className?: string;
}

export function BrandLogo({ className = 'w-7 h-7' }: BrandLogoProps) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M20 3L35 9V19.6C35 28.9 28.6 34.9 20 37.5C11.4 34.9 5 28.9 5 19.6V9L20 3Z"
        fill="#0B111E"
        stroke="#3B82F6"
        strokeWidth="2"
      />
      <path
        d="M11 20H29"
        stroke="#2563EB"
        strokeOpacity="0.45"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <path
        d="M20 9.5V30.5"
        stroke="#2563EB"
        strokeOpacity="0.25"
        strokeWidth="1.2"
        strokeLinecap="round"
      />
      <path
        d="M13.5 19.8L18 24.3L26.8 14.8"
        stroke="#60A5FA"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
